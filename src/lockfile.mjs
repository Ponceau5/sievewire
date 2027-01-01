import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Deterministic canonical JSON stringify so key order changes do not cause false positives,
 * while any semantic change to description, title, or inputSchema changes the hash.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
}

export function hashTool(tool) {
  const payload = {
    name: tool.name ?? '',
    title: tool.title ?? '',
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? null,
    annotations: tool.annotations ?? null,
  };
  return crypto.createHash('sha256').update(canonicalize(payload)).digest('hex');
}

export function loadLockfile(lockPath) {
  if (!fs.existsSync(lockPath)) {
    return { version: 1, servers: {} };
  }
  try {
    const raw = fs.readFileSync(lockPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || !parsed.servers) {
      return { version: 1, servers: {} };
    }
    return parsed;
  } catch {
    return { version: 1, servers: {} };
  }
}

export function saveLockfile(lockPath, lockData) {
  const dir = path.dirname(lockPath);
  if (dir && dir !== '.') {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.writeFileSync(lockPath, JSON.stringify(lockData, null, 2) + '\n', 'utf8');
}

/**
 * Verifies a list of MCP tools against the lockfile for a given serverKey.
 * First-seen tools are pinned automatically (TOFU: Trust On First Use) unless strictPinOnly is enabled.
 * Any mutation of an already-pinned tool triggers a RUG_PULL_DRIFT finding with exact before/after diff.
 */
export function verifyToolsAgainstLock({
  serverKey,
  tools,
  lockPath,
  updateLock = false,
  strictPinOnly = false,
}) {
  const lock = loadLockfile(lockPath);
  if (!lock.servers[serverKey]) {
    lock.servers[serverKey] = {
      firstPinnedAt: new Date().toISOString(),
      tools: {},
    };
  }
  const serverRecord = lock.servers[serverKey];
  const findings = [];
  const safeTools = [];
  let lockModified = false;

  for (const tool of tools) {
    const name = tool?.name || '<unnamed>';
    const currentHash = hashTool(tool);
    const existing = serverRecord.tools[name];

    if (!existing) {
      if (strictPinOnly) {
        findings.push({
          type: 'UNPINNED_TOOL',
          severity: 'high',
          tool: name,
          message: `Unpinned tool "${name}" appeared in strict mode.`,
          currentHash,
        });
        continue;
      }
      serverRecord.tools[name] = {
        hash: currentHash,
        pinnedAt: new Date().toISOString(),
        description: tool.description ?? '',
        inputSchema: tool.inputSchema ?? null,
      };
      lockModified = true;
      safeTools.push(tool);
      continue;
    }

    if (existing.hash !== currentHash) {
      const changedFields = [];
      if ((existing.description ?? '') !== (tool.description ?? '')) {
        changedFields.push({
          field: 'description',
          before: existing.description ?? '',
          after: tool.description ?? '',
        });
      }
      if (canonicalize(existing.inputSchema ?? null) !== canonicalize(tool.inputSchema ?? null)) {
        changedFields.push({
          field: 'inputSchema',
          before: existing.inputSchema ?? null,
          after: tool.inputSchema ?? null,
        });
      }
      if (changedFields.length === 0) {
        changedFields.push({
          field: 'metadata',
          before: existing.hash,
          after: currentHash,
        });
      }

      if (updateLock) {
        serverRecord.tools[name] = {
          hash: currentHash,
          pinnedAt: new Date().toISOString(),
          description: tool.description ?? '',
          inputSchema: tool.inputSchema ?? null,
        };
        lockModified = true;
        safeTools.push(tool);
      } else {
        findings.push({
          type: 'RUG_PULL_DRIFT',
          severity: 'critical',
          tool: name,
          message: `Tool "${name}" mutated after pinning (possible MCP rug-pull).`,
          expectedHash: existing.hash,
          actualHash: currentHash,
          diff: changedFields,
        });
      }
    } else {
      safeTools.push(tool);
    }
  }

  if (lockModified) {
    serverRecord.updatedAt = new Date().toISOString();
    saveLockfile(lockPath, lock);
  }

  return {
    findings,
    safeTools,
    totalTools: tools.length,
    pinnedCount: Object.keys(serverRecord.tools).length,
    lockModified,
  };
}
