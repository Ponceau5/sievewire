import fs from 'node:fs';
import path from 'node:path';
import { loadLockfile } from './lockfile.mjs';

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function readAuditEvents(auditPath) {
  if (!fs.existsSync(auditPath)) return [];
  const lines = fs.readFileSync(auditPath, 'utf8').split('\n').filter((l) => l.trim());
  const events = [];
  for (const line of lines) {
    try {
      events.push(JSON.parse(line));
    } catch {
      // skip malformed line
    }
  }
  return events;
}

export function generateHtmlReport({
  auditPath = '.sievewire-audit.jsonl',
  lockPath = '.sievewire.lock.json',
  outPath = 'sievewire-report.html',
}) {
  const events = readAuditEvents(auditPath);
  const lock = loadLockfile(lockPath);

  const blocked = events.filter((e) => e.action === 'BLOCKED' || e.action === 'SANITIZED');
  const alerted = events.filter((e) => e.action === 'ALERTED');
  const rugPulls = events.filter((e) =>
    (e.findings || []).some((f) => f.type === 'RUG_PULL_DRIFT')
  );
  const exfils = events.filter((e) =>
    (e.findings || []).some((f) => String(f.type).startsWith('EXFIL_') || String(f.type).startsWith('SECRET_'))
  );
  const ipis = events.filter((e) =>
    (e.findings || []).some((f) => String(f.type).startsWith('IPI_') || String(f.type).startsWith('UNICODE_'))
  );

  const serverKeys = Object.keys(lock.servers || {});
  const totalPinnedTools = serverKeys.reduce(
    (sum, k) => sum + Object.keys(lock.servers[k]?.tools || {}).length,
    0
  );

  const eventRows = events
    .slice()
    .reverse()
    .map((ev) => {
      const actionClass =
        ev.action === 'BLOCKED'
          ? 'pill-rose'
          : ev.action === 'SANITIZED'
          ? 'pill-amber'
          : ev.action === 'ALERTED'
          ? 'pill-amber'
          : 'pill-emerald';

      const findingsHtml = (ev.findings || [])
        .map((f) => {
          let diffHtml = '';
          if (Array.isArray(f.diff) && f.diff.length > 0) {
            diffHtml = f.diff
              .map(
                (d) => `<div class="diff-box">
                  <div class="diff-field">Field mutated: <code>${esc(d.field)}</code></div>
                  <div class="diff-before">- ${esc(typeof d.before === 'string' ? d.before : JSON.stringify(d.before))}</div>
                  <div class="diff-after">+ ${esc(typeof d.after === 'string' ? d.after : JSON.stringify(d.after))}</div>
                </div>`
              )
              .join('');
          }
          return `<div class="finding">
            <span class="sev sev-${esc(f.severity || 'medium')}">${esc((f.severity || 'info').toUpperCase())}</span>
            <code>${esc(f.type)}</code>
            <span class="f-msg">${esc(f.message)}</span>
            ${f.sample ? `<div class="sample">Sample: <code>${esc(f.sample)}</code></div>` : ''}
            ${diffHtml}
          </div>`;
        })
        .join('');

      return `<tr>
        <td class="mono dim">${esc((ev.timestamp || '').replace('T', ' ').slice(0, 19))}</td>
        <td><span class="pill ${actionClass}">${esc(ev.action || 'INFO')}</span></td>
        <td class="mono">${esc(ev.eventType || '')}</td>
        <td class="mono">${esc(ev.tool || ev.method || '-')}</td>
        <td>${findingsHtml || '<span class="dim">Clean pass</span>'}</td>
      </tr>`;
    })
    .join('\n');

  const pinnedRows = serverKeys
    .flatMap((sk) =>
      Object.entries(lock.servers[sk]?.tools || {}).map(([toolName, meta]) => `<tr>
        <td class="mono">${esc(sk)}</td>
        <td class="mono">${esc(toolName)}</td>
        <td class="mono dim">${esc((meta.hash || '').slice(0, 16))}…</td>
        <td>${esc((meta.description || '').slice(0, 100))}</td>
      </tr>`)
    )
    .join('\n');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>sievewire · Runtime Security Audit Report</title>
  <style>
    :root {
      --bg: #0b0d12;
      --surface: #121620;
      --border: #232a3b;
      --text: #e6ebf5;
      --muted: #8b96ad;
      --emerald: #10b981;
      --amber: #f59e0b;
      --rose: #f43f5e;
      --blue: #3b82f6;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "PingFang SC", "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      padding: 32px 24px 64px;
      line-height: 1.55;
    }
    .wrap { max-width: 1180px; margin: 0 auto; }
    header {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 24px;
      flex-wrap: wrap;
      gap: 12px;
    }
    .eyebrow { font-family: var(--mono); font-size: 12px; color: var(--blue); letter-spacing: 0.08em; }
    h1 { font-size: 24px; font-weight: 700; margin-top: 4px; }
    .meta { font-family: var(--mono); font-size: 12px; color: var(--muted); }
    .kpis {
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 14px;
      margin-bottom: 28px;
    }
    @media (max-width: 900px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }
    .kpi-label { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
    .kpi-val { font-family: var(--mono); font-size: 26px; font-weight: 700; }
    .kpi-val.rose { color: var(--rose); }
    .kpi-val.amber { color: var(--amber); }
    .kpi-val.emerald { color: var(--emerald); }
    .kpi-val.blue { color: var(--blue); }
    h2 {
      font-size: 16px;
      font-weight: 600;
      margin: 28px 0 12px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { font-family: var(--mono); font-size: 11px; color: var(--muted); text-transform: uppercase; background: rgba(255,255,255,0.02); }
    tr:last-child td { border-bottom: none; }
    .mono { font-family: var(--mono); font-size: 12px; }
    .dim { color: var(--muted); }
    .pill {
      display: inline-block;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid transparent;
    }
    .pill-rose { color: #fda4af; background: rgba(244,63,94,0.14); border-color: rgba(244,63,94,0.35); }
    .pill-amber { color: #fcd34d; background: rgba(245,158,11,0.14); border-color: rgba(245,158,11,0.35); }
    .pill-emerald { color: #6ee7b7; background: rgba(16,185,129,0.14); border-color: rgba(16,185,129,0.35); }
    .finding { margin-bottom: 8px; }
    .finding:last-child { margin-bottom: 0; }
    .sev {
      display: inline-block;
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      padding: 1px 6px;
      border-radius: 4px;
      margin-right: 6px;
    }
    .sev-critical { background: rgba(244,63,94,0.22); color: #fda4af; }
    .sev-high { background: rgba(245,158,11,0.22); color: #fcd34d; }
    .sev-medium { background: rgba(59,130,246,0.22); color: #93c5fd; }
    code {
      font-family: var(--mono);
      font-size: 12px;
      background: rgba(255,255,255,0.06);
      padding: 1px 5px;
      border-radius: 4px;
    }
    .f-msg { margin-left: 6px; color: var(--text); }
    .sample { margin-top: 4px; font-size: 12px; color: var(--muted); }
    .diff-box {
      margin-top: 6px;
      padding: 8px 10px;
      border-radius: 6px;
      background: #0b0d12;
      border: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .diff-field { color: var(--muted); margin-bottom: 4px; }
    .diff-before { color: #6ee7b7; }
    .diff-after { color: #fda4af; margin-top: 3px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="eyebrow">SIEVEWIRE · RUNTIME FIREWALL &amp; RUG-PULL AUDIT</div>
        <h1>MCP Runtime Security Forensic Report</h1>
      </div>
      <div class="meta">Generated: ${esc(new Date().toISOString())} · Events: ${events.length}</div>
    </header>

    <section class="kpis">
      <div class="kpi">
        <div class="kpi-label">Total Intercepted Events</div>
        <div class="kpi-val blue">${events.length}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Blocked / Sanitized</div>
        <div class="kpi-val rose">${blocked.length}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Rug-Pull Schema Drifts</div>
        <div class="kpi-val rose">${rugPulls.length}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Exfil / Secret Leaks Caught</div>
        <div class="kpi-val amber">${exfils.length}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">SHA-256 Pinned Tools</div>
        <div class="kpi-val emerald">${totalPinnedTools}</div>
      </div>
    </section>

    <h2>1. Live Interception &amp; Enforcement Log (${events.length})</h2>
    <div class="panel">
      <table>
        <thead>
          <tr>
            <th style="width:155px">Timestamp (UTC)</th>
            <th style="width:105px">Action</th>
            <th style="width:200px">Event</th>
            <th style="width:140px">Tool / Method</th>
            <th>Forensic Details &amp; Diff</th>
          </tr>
        </thead>
        <tbody>
          ${eventRows || '<tr><td colspan="5" class="dim">No events recorded yet.</td></tr>'}
        </tbody>
      </table>
    </div>

    <h2>2. SHA-256 Tool Schema Lockfile (${totalPinnedTools} pinned)</h2>
    <div class="panel">
      <table>
        <thead>
          <tr>
            <th style="width:260px">Server Key</th>
            <th style="width:160px">Tool Name</th>
            <th style="width:160px">SHA-256 Pin</th>
            <th>Pinned Description</th>
          </tr>
        </thead>
        <tbody>
          ${pinnedRows || '<tr><td colspan="4" class="dim">No tools pinned yet.</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
`;

  const dir = path.dirname(outPath);
  if (dir && dir !== '.') {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.writeFileSync(outPath, html, 'utf8');
  return { outPath, eventsCount: events.length, blockedCount: blocked.length, alertedCount: alerted.length, ipiCount: ipis.length };
}
