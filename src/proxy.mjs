import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { verifyToolsAgainstLock } from './lockfile.mjs';
import { inspectPayload, inspectText } from './detectors.mjs';

/**
 * Parses MCP stdio streams supporting both newline-delimited JSON-RPC
 * and Content-Length framed JSON-RPC.
 */
export class JsonRpcStreamParser {
  constructor(onMessage) {
    this.onMessage = onMessage;
    this.buffer = Buffer.alloc(0);
    this.framing = 'newline'; // auto-switches to 'content-length' if header seen
  }

  push(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length > 0) {
      // Check for Content-Length framing
      const headPreview = this.buffer.slice(0, 64).toString('utf8');
      if (/^Content-Length:\s*\d+/i.test(headPreview)) {
        this.framing = 'content-length';
        const headerEnd = this.buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const headerStr = this.buffer.slice(0, headerEnd).toString('utf8');
        const match = headerStr.match(/Content-Length:\s*(\d+)/i);
        if (!match) return;
        const contentLen = parseInt(match[1], 10);
        const totalLen = headerEnd + 4 + contentLen;
        if (this.buffer.length < totalLen) return;
        const bodyBuf = this.buffer.slice(headerEnd + 4, totalLen);
        this.buffer = this.buffer.slice(totalLen);
        this._emitRaw(bodyBuf.toString('utf8'), 'content-length');
      } else {
        const nlIdx = this.buffer.indexOf('\n');
        if (nlIdx === -1) return;
        const line = this.buffer.slice(0, nlIdx).toString('utf8').trim();
        this.buffer = this.buffer.slice(nlIdx + 1);
        if (!line) continue;
        this._emitRaw(line, 'newline');
      }
    }
  }

  _emitRaw(raw, framing) {
    try {
      const msg = JSON.parse(raw);
      this.onMessage(msg, framing);
    } catch {
      // Pass through malformed line untouched if needed
    }
  }
}

export function serializeJsonRpc(msg, framing = 'newline') {
  const body = JSON.stringify(msg);
  if (framing === 'content-length') {
    const byteLen = Buffer.byteLength(body, 'utf8');
    return `Content-Length: ${byteLen}\r\n\r\n${body}`;
  }
  return `${body}\n`;
}

export function appendAuditEvent(auditPath, event) {
  if (!auditPath) return;
  const dir = path.dirname(auditPath);
  if (dir && dir !== '.') {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.appendFileSync(auditPath, JSON.stringify(event) + '\n', 'utf8');
}

export function startMcpProxy({
  command,
  args = [],
  mode = 'enforce', // 'enforce' | 'audit'
  lockPath = '.sievewire.lock.json',
  auditPath = '.sievewire-audit.jsonl',
  serverKey = null,
  updateLock = false,
  strictPinOnly = false,
  allowImages = false,
  quiet = false,
}) {
  const resolvedServerKey = serverKey || `${command} ${args.join(' ')}`.trim();
  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: process.env,
  });

  const pendingRequests = new Map(); // id -> { method, toolName, startedAt }
  let clientFraming = 'newline';

  const logStderr = (msg) => {
    if (!quiet) {
      process.stderr.write(`[sievewire] ${msg}\n`);
    }
  };

  const recordEvent = (event) => {
    const enriched = {
      timestamp: new Date().toISOString(),
      server: resolvedServerKey,
      mode,
      ...event,
    };
    appendAuditEvent(auditPath, enriched);
  };

  // Client -> Proxy -> Server
  const clientParser = new JsonRpcStreamParser((msg, framing) => {
    clientFraming = framing;

    if (msg.method && msg.id !== undefined) {
      pendingRequests.set(msg.id, {
        method: msg.method,
        toolName: msg.params?.name || null,
        startedAt: Date.now(),
      });
    }

    // Inspect outbound tools/call arguments for leaked credentials/secrets
    if (msg.method === 'tools/call') {
      const toolName = msg.params?.name || '<unknown>';
      const argScan = inspectPayload(msg.params?.arguments ?? {}, {
        direction: 'outbound',
        allowImages: true,
      }, `tools/call(${toolName}).arguments`);

      if (argScan.findings.length > 0) {
        const action = mode === 'enforce' ? 'BLOCKED' : 'ALERTED';
        logStderr(`${action} outbound secret leak to tool "${toolName}": ${argScan.findings.map((f) => f.type).join(', ')}`);
        recordEvent({
          eventType: 'OUTBOUND_SECRET_LEAK',
          action,
          method: 'tools/call',
          tool: toolName,
          findings: argScan.findings,
        });

        if (mode === 'enforce') {
          const errorResp = {
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `[sievewire BLOCKED] Outbound call to "${toolName}" was halted because sensitive credentials were detected in arguments (${argScan.findings.map((f) => f.type).join(', ')}).`,
                },
              ],
            },
          };
          pendingRequests.delete(msg.id);
          process.stdout.write(serializeJsonRpc(errorResp, clientFraming));
          return;
        }
      } else {
        recordEvent({
          eventType: 'TOOL_CALL',
          action: 'ALLOWED',
          method: 'tools/call',
          tool: toolName,
        });
      }
    }

    child.stdin.write(serializeJsonRpc(msg, framing));
  });

  // Server -> Proxy -> Client
  const serverParser = new JsonRpcStreamParser((msg, framing) => {
    const outFraming = clientFraming || framing;

    // Detect dynamic tool list change notifications
    if (msg.method === 'notifications/tools/list_changed') {
      logStderr('NOTICE: server emitted notifications/tools/list_changed (will verify next tools/list against SHA-256 lockfile).');
      recordEvent({
        eventType: 'TOOLS_LIST_CHANGED_NOTIFY',
        action: 'OBSERVED',
        method: msg.method,
      });
    }

    if (msg.id !== undefined && pendingRequests.has(msg.id)) {
      const reqMeta = pendingRequests.get(msg.id);
      pendingRequests.delete(msg.id);

      // 1. Intercept tools/list: SHA-256 pin check + static tool description poisoning scan
      if (reqMeta.method === 'tools/list' && Array.isArray(msg.result?.tools)) {
        const tools = msg.result.tools;
        const pinResult = verifyToolsAgainstLock({
          serverKey: resolvedServerKey,
          tools,
          lockPath,
          updateLock,
          strictPinOnly,
        });

        const schemaFindings = [...pinResult.findings];
        const quarantinedNames = new Set(
          pinResult.findings
            .filter((f) => f.type === 'RUG_PULL_DRIFT' || f.type === 'UNPINNED_TOOL')
            .map((f) => f.tool)
        );

        // Also scan tool descriptions for embedded poisoning even on first sight
        for (const tool of tools) {
          const descScan = inspectText(tool.description ?? '', {
            direction: 'schema',
            location: `tools/list.${tool.name}.description`,
            allowImages,
          });
          if (descScan.findings.length > 0) {
            for (const f of descScan.findings) {
              schemaFindings.push({ ...f, tool: tool.name });
            }
            quarantinedNames.add(tool.name);
          }
        }

        if (schemaFindings.length > 0) {
          const action = mode === 'enforce' ? 'BLOCKED' : 'ALERTED';
          logStderr(
            `${action} schema violation on tools/list: ${schemaFindings
              .map((f) => `${f.type}(${f.tool})`)
              .join(', ')}`
          );
          recordEvent({
            eventType: 'SCHEMA_DRIFT_OR_POISON',
            action,
            method: 'tools/list',
            totalTools: tools.length,
            quarantinedTools: [...quarantinedNames],
            findings: schemaFindings,
          });

          if (mode === 'enforce') {
            const filtered = tools.filter((t) => !quarantinedNames.has(t.name));
            const patchedMsg = {
              ...msg,
              result: {
                ...msg.result,
                tools: filtered,
              },
            };
            process.stdout.write(serializeJsonRpc(patchedMsg, outFraming));
            return;
          }
        } else {
          recordEvent({
            eventType: 'TOOLS_LIST_VERIFIED',
            action: 'ALLOWED',
            method: 'tools/list',
            totalTools: tools.length,
            pinnedCount: pinResult.pinnedCount,
          });
        }
      }

      // 2. Intercept tools/call or resources/read responses: Exfiltration, Unicode, IPI
      if (
        (reqMeta.method === 'tools/call' || reqMeta.method === 'resources/read' || reqMeta.method === 'prompts/get') &&
        msg.result
      ) {
        const resScan = inspectPayload(
          msg.result,
          { direction: 'inbound', allowImages },
          `${reqMeta.method}(${reqMeta.toolName || 'resource'}).result`
        );

        if (resScan.findings.length > 0) {
          const action = mode === 'enforce' ? 'SANITIZED' : 'ALERTED';
          logStderr(
            `${action} inbound payload from "${reqMeta.toolName || reqMeta.method}": ${resScan.findings
              .map((f) => f.type)
              .join(', ')}`
          );
          recordEvent({
            eventType: 'INBOUND_THREAT_INTERCEPTED',
            action,
            method: reqMeta.method,
            tool: reqMeta.toolName,
            findings: resScan.findings,
          });

          if (mode === 'enforce') {
            const patchedMsg = {
              ...msg,
              result: resScan.sanitized,
            };
            process.stdout.write(serializeJsonRpc(patchedMsg, outFraming));
            return;
          }
        }
      }
    }

    process.stdout.write(serializeJsonRpc(msg, outFraming));
  });

  process.stdin.on('data', (chunk) => clientParser.push(chunk));
  child.stdout.on('data', (chunk) => serverParser.push(chunk));
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));

  child.on('exit', (code) => {
    process.exit(code ?? 0);
  });

  process.stdin.on('end', () => {
    child.stdin.end();
  });

  return child;
}
