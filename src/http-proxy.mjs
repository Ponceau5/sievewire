import http from 'node:http';
import { verifyToolsAgainstLock } from './lockfile.mjs';
import { inspectPayload, inspectText } from './detectors.mjs';
import { appendAuditEvent } from './proxy.mjs';

/**
 * Inspects a single JSON-RPC response object from a remote Streamable HTTP / SSE MCP server
 * using the exact same SHA-256 pinning and inbound threat rules as stdio mode.
 */
function inspectRpcResponse(msg, reqMeta, ctx) {
  const { mode, lockPath, serverKey, updateLock, strictPinOnly, allowImages, recordEvent, logStderr } = ctx;

  if (!msg || typeof msg !== 'object') return msg;

  // 1. tools/list SHA-256 pinning + description poisoning scan
  if (reqMeta.method === 'tools/list' && Array.isArray(msg.result?.tools)) {
    const tools = msg.result.tools;
    const pinResult = verifyToolsAgainstLock({
      serverKey,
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
        `[http] ${action} schema violation on tools/list: ${schemaFindings
          .map((f) => `${f.type}(${f.tool})`)
          .join(', ')}`
      );
      recordEvent({
        transport: 'streamable-http',
        eventType: 'SCHEMA_DRIFT_OR_POISON',
        action,
        method: 'tools/list',
        totalTools: tools.length,
        quarantinedTools: [...quarantinedNames],
        findings: schemaFindings,
      });

      if (mode === 'enforce') {
        return {
          ...msg,
          result: {
            ...msg.result,
            tools: tools.filter((t) => !quarantinedNames.has(t.name)),
          },
        };
      }
    } else {
      recordEvent({
        transport: 'streamable-http',
        eventType: 'TOOLS_LIST_VERIFIED',
        action: 'ALLOWED',
        method: 'tools/list',
        totalTools: tools.length,
        pinnedCount: pinResult.pinnedCount,
      });
    }
  }

  // 2. tools/call, resources/read, prompts/get inbound response guard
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
        `[http] ${action} inbound payload from "${reqMeta.toolName || reqMeta.method}": ${resScan.findings
          .map((f) => f.type)
          .join(', ')}`
      );
      recordEvent({
        transport: 'streamable-http',
        eventType: 'INBOUND_THREAT_INTERCEPTED',
        action,
        method: reqMeta.method,
        tool: reqMeta.toolName,
        findings: resScan.findings,
      });

      if (mode === 'enforce') {
        return {
          ...msg,
          result: resScan.sanitized,
        };
      }
    }
  }

  return msg;
}

/**
 * Starts a local-only Streamable HTTP / SSE transparent reverse proxy for remote MCP servers.
 */
export function startHttpMcpProxy({
  targetUrl,
  host = '127.0.0.1',
  port = 8787,
  mode = 'enforce',
  lockPath = '.sievewire.lock.json',
  auditPath = '.sievewire-audit.jsonl',
  serverKey = null,
  updateLock = false,
  strictPinOnly = false,
  allowImages = false,
  quiet = false,
}) {
  const resolvedTarget = new URL(targetUrl);
  const resolvedServerKey = serverKey || resolvedTarget.origin + resolvedTarget.pathname;

  const logStderr = (msg) => {
    if (!quiet) process.stderr.write(`[sievewire] ${msg}\n`);
  };

  const recordEvent = (event) => {
    appendAuditEvent(auditPath, {
      timestamp: new Date().toISOString(),
      server: resolvedServerKey,
      mode,
      ...event,
    });
  };

  const ctx = {
    mode,
    lockPath,
    serverKey: resolvedServerKey,
    updateLock,
    strictPinOnly,
    allowImages,
    recordEvent,
    logStderr,
  };

  const server = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      let reqMeta = { method: null, toolName: null, id: undefined };
      let parsedBody = null;

      if (rawBody.trim()) {
        try {
          parsedBody = JSON.parse(rawBody);
          reqMeta = {
            method: parsedBody.method || null,
            toolName: parsedBody.params?.name || null,
            id: parsedBody.id,
          };
        } catch {
          // Non-JSON body, forward as-is
        }
      }

      // Outbound secret leak guard before forwarding to remote HTTPS MCP server
      if (parsedBody && parsedBody.method === 'tools/call') {
        const toolName = parsedBody.params?.name || '<unknown>';
        const argScan = inspectPayload(
          parsedBody.params?.arguments ?? {},
          { direction: 'outbound', allowImages: true },
          `tools/call(${toolName}).arguments`
        );

        if (argScan.findings.length > 0) {
          const action = mode === 'enforce' ? 'BLOCKED' : 'ALERTED';
          logStderr(`[http] ${action} outbound secret leak to "${toolName}": ${argScan.findings.map((f) => f.type).join(', ')}`);
          recordEvent({
            transport: 'streamable-http',
            eventType: 'OUTBOUND_SECRET_LEAK',
            action,
            method: 'tools/call',
            tool: toolName,
            findings: argScan.findings,
          });

          if (mode === 'enforce') {
            const blockedRpc = {
              jsonrpc: '2.0',
              id: parsedBody.id ?? null,
              result: {
                isError: true,
                content: [
                  {
                    type: 'text',
                    text: `[sievewire BLOCKED] Outbound HTTP call to "${toolName}" was halted because sensitive credentials were detected (${argScan.findings.map((f) => f.type).join(', ')}).`,
                  },
                ],
              },
            };
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify(blockedRpc));
            return;
          }
        } else {
          recordEvent({
            transport: 'streamable-http',
            eventType: 'TOOL_CALL',
            action: 'ALLOWED',
            method: 'tools/call',
            tool: toolName,
          });
        }
      }

      // Forward request to target MCP server
      const upstreamUrl = new URL(req.url || '/', resolvedTarget);
      if (resolvedTarget.pathname !== '/' && (!req.url || req.url === '/')) {
        upstreamUrl.pathname = resolvedTarget.pathname;
      }

      const fwdHeaders = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (['host', 'content-length', 'connection'].includes(k.toLowerCase())) continue;
        if (v !== undefined) fwdHeaders[k] = v;
      }

      const upstreamRes = await fetch(upstreamUrl, {
        method: req.method,
        headers: fwdHeaders,
        body: ['GET', 'HEAD'].includes(req.method || 'GET') ? undefined : rawBody,
      });

      const contentType = upstreamRes.headers.get('content-type') || '';
      const outHeaders = {};
      upstreamRes.headers.forEach((v, k) => {
        if (['content-length', 'content-encoding', 'transfer-encoding'].includes(k.toLowerCase())) return;
        outHeaders[k] = v;
      });

      // Handle SSE (text/event-stream) responses frame-by-frame
      if (contentType.includes('text/event-stream')) {
        const sseText = await upstreamRes.text();
        const lines = sseText.split('\n');
        const processedLines = lines.map((line) => {
          if (!line.startsWith('data:')) return line;
          const jsonPart = line.slice(5).trim();
          if (!jsonPart || jsonPart === '[DONE]') return line;
          try {
            const msg = JSON.parse(jsonPart);
            const checked = inspectRpcResponse(msg, reqMeta, ctx);
            return `data: ${JSON.stringify(checked)}`;
          } catch {
            return line;
          }
        });
        res.writeHead(upstreamRes.status, outHeaders);
        res.end(processedLines.join('\n'));
        return;
      }

      // Handle standard JSON responses
      if (contentType.includes('application/json')) {
        const jsonText = await upstreamRes.text();
        let outText = jsonText;
        try {
          const msg = JSON.parse(jsonText);
          const checked = Array.isArray(msg)
            ? msg.map((m) => inspectRpcResponse(m, reqMeta, ctx))
            : inspectRpcResponse(msg, reqMeta, ctx);
          outText = JSON.stringify(checked);
        } catch {
          // leave untouched
        }
        res.writeHead(upstreamRes.status, outHeaders);
        res.end(outText);
        return;
      }

      // Pass through other content types
      const buf = Buffer.from(await upstreamRes.arrayBuffer());
      res.writeHead(upstreamRes.status, outHeaders);
      res.end(buf);
    } catch (err) {
      logStderr(`[http] proxy error: ${err.message}`);
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'sievewire upstream proxy error', detail: err.message }));
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      logStderr(`HTTP/SSE proxy listening on http://${host}:${addr.port} -> ${resolvedTarget.href}`);
      resolve({ server, port: addr.port, host });
    });
  });
}
