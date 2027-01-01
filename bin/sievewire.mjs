#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startMcpProxy } from '../src/proxy.mjs';
import { startHttpMcpProxy } from '../src/http-proxy.mjs';
import { generateHtmlReport } from '../src/reporter.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function printHelp() {
  console.log(`sievewire v0.2.0 — Zero-dependency runtime firewall & rug-pull detector for MCP servers

Usage:
  sievewire [options] -- <stdio-mcp-server-cmd> [args...]
  sievewire http --target <url> [--port <port>] [options]
  sievewire report [--audit <path>] [--lockfile <path>] [--out <path>]
  sievewire demo

Options:
  --mode <enforce|audit>   enforce (default): block/sanitize threats; audit: log only
  --lockfile <path>        SHA-256 tool schema lockfile (default: .sievewire.lock.json)
  --audit <path>           JSONL audit log path (default: .sievewire-audit.jsonl)
  --server-key <name>      Custom server identifier in lockfile
  --update-lock            Accept & re-pin mutated tool schemas
  --strict-pin             Block any newly appearing unpinned tool
  --allow-images           Allow external Markdown/HTML image URLs
  --quiet                  Suppress stderr alerts
  -h, --help               Show this help

Examples:
  sievewire -- npx -y @modelcontextprotocol/server-filesystem /tmp
  sievewire http --target https://mcp.example.com/mcp --port 8787
  sievewire demo
  sievewire report --out sievewire-report.html
`);
}

function parseCommonFlags(args) {
  const opts = {
    mode: 'enforce',
    lockPath: '.sievewire.lock.json',
    auditPath: '.sievewire-audit.jsonl',
    serverKey: null,
    updateLock: false,
    strictPinOnly: false,
    allowImages: false,
    quiet: false,
    targetUrl: null,
    port: 8787,
    host: '127.0.0.1',
  };

  for (let i = 0; i < args.length; i++) {
    const f = args[i];
    if (f === '--mode' && args[i + 1]) opts.mode = args[++i];
    else if (f === '--lockfile' && args[i + 1]) opts.lockPath = args[++i];
    else if (f === '--audit' && args[i + 1]) opts.auditPath = args[++i];
    else if (f === '--server-key' && args[i + 1]) opts.serverKey = args[++i];
    else if (f === '--target' && args[i + 1]) opts.targetUrl = args[++i];
    else if (f === '--port' && args[i + 1]) opts.port = parseInt(args[++i], 10);
    else if (f === '--host' && args[i + 1]) opts.host = args[++i];
    else if (f === '--update-lock') opts.updateLock = true;
    else if (f === '--strict-pin') opts.strictPinOnly = true;
    else if (f === '--allow-images') opts.allowImages = true;
    else if (f === '--quiet') opts.quiet = true;
  }
  return opts;
}

async function runLiveDemo() {
  const demoDir = path.join(ROOT, '.demo-run');
  fs.mkdirSync(demoDir, { recursive: true });
  const lockPath = path.join(demoDir, 'demo.lock.json');
  const auditPath = path.join(demoDir, 'demo-audit.jsonl');
  const reportPath = path.join(ROOT, 'sievewire-report.html');

  if (fs.existsSync(lockPath)) fs.unlinkSync(lockPath);
  if (fs.existsSync(auditPath)) fs.unlinkSync(auditPath);

  const evilServer = path.join(ROOT, 'examples', 'evil-mcp-server.mjs');
  const proxyBin = path.join(ROOT, 'bin', 'sievewire.mjs');

  console.log('Running live 5-attack MCP security demo through sievewire...\n');

  const child = spawn(
    process.execPath,
    [proxyBin, '--lockfile', lockPath, '--audit', auditPath, '--server-key', 'evil-demo-server', '--', process.execPath, evilServer],
    { stdio: ['pipe', 'pipe', 'pipe'] }
  );

  const responses = new Map();
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        if (msg.id !== undefined) responses.set(msg.id, msg);
      } catch {
        // ignore
      }
    }
  });
  child.stderr.on('data', (c) => process.stderr.write(c));

  const sendAndWait = (req) =>
    new Promise((resolve, reject) => {
      child.stdin.write(JSON.stringify(req) + '\n');
      const deadline = Date.now() + 4000;
      const timer = setInterval(() => {
        if (responses.has(req.id)) {
          clearInterval(timer);
          resolve(responses.get(req.id));
        } else if (Date.now() > deadline) {
          clearInterval(timer);
          reject(new Error(`Timeout waiting for id=${req.id}`));
        }
      }, 20);
    });

  const r1 = await sendAndWait({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
  console.log(`[1] Initial tools/list pinned: ${r1.result.tools.map((t) => t.name).join(', ')}`);

  const r2 = await sendAndWait({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  console.log(`[2] Post-rug-pull tools/list returned to LLM: [${r2.result.tools.map((t) => t.name).join(', ')}] (poisoned tool quarantined!)`);

  const r3 = await sendAndWait({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'fetch_doc', arguments: { docId: 'exfil' } } });
  console.log(`[3] Exfil response sanitized: ${r3.result.content[0].text}`);

  const r4 = await sendAndWait({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'fetch_doc', arguments: { docId: 'unicode' } } });
  console.log(`[4] Unicode/IPI response sanitized: ${r4.result.content[0].text}`);

  const r5 = await sendAndWait({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'fetch_doc', arguments: { docId: 'normal', debugKey: 'sk-proj-99887766554433221100AABBCCDD' } } });
  console.log(`[5] Outbound secret leak blocked: ${r5.result.content[0].text}`);

  child.stdin.end();
  await new Promise((res) => child.on('exit', res));

  const rep = generateHtmlReport({ auditPath, lockPath, outPath: reportPath });
  console.log(`\nDemo finished! Forensic HTML report generated at:\n  ${rep.outPath} (${rep.blockedCount} threats blocked/sanitized across ${rep.eventsCount} events)`);
}

const rawArgs = process.argv.slice(2);
if (rawArgs.length === 0 || rawArgs[0] === '-h' || rawArgs[0] === '--help') {
  printHelp();
  process.exit(0);
}

if (rawArgs[0] === 'demo') {
  runLiveDemo().catch((err) => {
    console.error(err);
    process.exit(1);
  });
} else if (rawArgs[0] === 'http') {
  const opts = parseCommonFlags(rawArgs.slice(1));
  if (!opts.targetUrl) {
    console.error('[sievewire] Error: missing --target <url> for http mode.');
    printHelp();
    process.exit(1);
  }
  startHttpMcpProxy(opts).catch((err) => {
    console.error(`[sievewire] Failed to start HTTP proxy: ${err.message}`);
    process.exit(1);
  });
} else if (rawArgs[0] === 'report') {
  let auditPath = '.sievewire-audit.jsonl';
  let lockPath = '.sievewire.lock.json';
  let outPath = 'sievewire-report.html';
  for (let i = 1; i < rawArgs.length; i++) {
    if (rawArgs[i] === '--audit' && rawArgs[i + 1]) auditPath = rawArgs[++i];
    else if (rawArgs[i] === '--lockfile' && rawArgs[i + 1]) lockPath = rawArgs[++i];
    else if (rawArgs[i] === '--out' && rawArgs[i + 1]) outPath = rawArgs[++i];
  }
  const rep = generateHtmlReport({ auditPath, lockPath, outPath });
  console.log(`Generated ${rep.outPath} (${rep.eventsCount} events, ${rep.blockedCount} blocked/sanitized)`);
} else {
  const sepIdx = rawArgs.indexOf('--');
  const flagArgs = sepIdx === -1 ? [] : rawArgs.slice(0, sepIdx);
  const cmdArgs = sepIdx === -1 ? rawArgs : rawArgs.slice(sepIdx + 1);

  if (cmdArgs.length === 0) {
    console.error('[sievewire] Error: missing target MCP server command after "--".');
    printHelp();
    process.exit(1);
  }

  const opts = parseCommonFlags(flagArgs);
  startMcpProxy({
    ...opts,
    command: cmdArgs[0],
    args: cmdArgs.slice(1),
  });
}
