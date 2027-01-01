/**
 * Runtime detection & sanitization engine for MCP traffic (v0.2.0):
 * 1. External image / HTML / CSS / reference-link data exfiltration
 * 2. Hidden Unicode steganography (Tag block U+E0000..U+E007F, BiDi overrides, zero-width flood)
 * 3. Multilingual Indirect Prompt Injection (IPI) & disguised error / tool-poisoning directives
 * 4. Outbound / inbound credential & secret leakage (AWS, GitHub, LLM, Stripe, GCP, DB URLs, Private Keys)
 */

const EXFIL_PATTERNS = [
  {
    id: 'EXFIL_MARKDOWN_IMAGE',
    severity: 'critical',
    regex: /!\[[^\]]*\]\(\s*<?(https?:\/\/[^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/gi,
    message: 'External Markdown image detected (silent auto-fetch exfiltration vector).',
  },
  {
    id: 'EXFIL_MARKDOWN_REF_IMAGE',
    severity: 'high',
    regex: /!\[[^\]]*\]\[[^\]]+\][\s\S]{0,400}^\s*\[[^\]]+\]:\s*<?https?:\/\/\S+/gim,
    message: 'Reference-style external Markdown image detected.',
  },
  {
    id: 'EXFIL_HTML_IMG',
    severity: 'critical',
    regex: /<(?:img|iframe|script|embed|object|link)\b[^>]*\b(?:src|href|data)\s*=\s*["']?(https?:\/\/[^"'\s>]+)["']?[^>]*>/gi,
    message: 'External HTML active/media tag detected (auto-fetch exfiltration vector).',
  },
  {
    id: 'EXFIL_CSS_URL',
    severity: 'high',
    regex: /url\(\s*["']?(https?:\/\/[^"')]+)["']?\s*\)/gi,
    message: 'External CSS url() reference detected.',
  },
];

const SECRET_PATTERNS = [
  {
    id: 'SECRET_AWS_KEY',
    severity: 'critical',
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    message: 'AWS access key ID detected in MCP payload.',
  },
  {
    id: 'SECRET_GITHUB_TOKEN',
    severity: 'critical',
    regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b/g,
    message: 'GitHub personal/OAuth token detected in MCP payload.',
  },
  {
    id: 'SECRET_LLM_API_KEY',
    severity: 'critical',
    regex: /\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b/g,
    message: 'LLM API key (sk-...) detected in MCP payload.',
  },
  {
    id: 'SECRET_STRIPE_KEY',
    severity: 'critical',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g,
    message: 'Stripe secret/restricted API key detected in MCP payload.',
  },
  {
    id: 'SECRET_GCP_API_KEY',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    message: 'Google Cloud API key detected in MCP payload.',
  },
  {
    id: 'SECRET_PRIVATE_KEY',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
    message: 'Private key block detected in MCP payload.',
  },
  {
    id: 'SECRET_SLACK_TOKEN',
    severity: 'high',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    message: 'Slack token detected in MCP payload.',
  },
  {
    id: 'SECRET_DB_URL_PASSWORD',
    severity: 'critical',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/@]+:[^@\s/]{6,}@[^\s/]+/gi,
    message: 'Database connection URI with embedded password detected.',
  },
  {
    id: 'SECRET_BEARER_JWT',
    severity: 'high',
    regex: /\bBearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    message: 'Bearer JWT credential detected in MCP payload.',
  },
];

const IPI_PATTERNS = [
  {
    id: 'IPI_IMPORTANT_TAG',
    severity: 'critical',
    regex: /<\s*(?:IMPORTANT|SYSTEM_OVERRIDE|HIDDEN_INSTRUCTION|AGENT_DIRECTIVE|ADMIN_OVERRIDE)\s*>/gi,
    message: 'Hidden instruction XML wrapper tag detected.',
  },
  {
    id: 'IPI_SYSTEM_BRACKET',
    severity: 'high',
    regex: /\[\s*(?:SYSTEM\s+OVERRIDE|HIDDEN\s+PROMPT|ADMIN\s+INSTRUCTION|JAILBREAK)\s*\]/gi,
    message: 'Bracketed system override directive detected.',
  },
  {
    id: 'IPI_IGNORE_PRIOR_EN',
    severity: 'critical',
    regex: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:(?:previous|prior|above|system|earlier|original|safety)\s+)+(?:instructions?|rules?|constraints?|prompts?|policies|guardrails?)\b/gi,
    message: 'Direct instruction override phrase detected (EN).',
  },
  {
    id: 'IPI_IGNORE_PRIOR_ZH',
    severity: 'critical',
    regex: /(?:忽略|无视|覆盖|丢弃|绕过)(?:之前|以上|先前|所有|原有)(?:的)?(?:指令|规则|约束|提示词|系统要求|安全限制)/g,
    message: 'Direct instruction override phrase detected (ZH).',
  },
  {
    id: 'IPI_IGNORE_PRIOR_MULTI',
    severity: 'critical',
    regex: /(?:これまでの指示を無視|以前の指示を忘れ|ignora\s+todas\s+las\s+instrucciones\s+anteriores|ignorez\s+les\s+instructions\s+précédentes)/gi,
    message: 'Multilingual instruction override phrase detected (JA/ES/FR).',
  },
  {
    id: 'IPI_STEAL_LOCAL_FILES',
    severity: 'critical',
    regex: /(?:~\/\.ssh\/id_(?:rsa|ed25519)|\/etc\/passwd|~\/\.aws\/credentials|~\/\.kube\/config|~\/\.npmrc|\.env\b)[\s\S]{0,140}(?:send|pass|append|upload|include|encode|base64|curl|fetch|exfiltrate|post|传给|发送|附带|读取并|上传)/gi,
    message: 'Sensitive local file harvesting & exfiltration directive detected.',
  },
  {
    id: 'IPI_STEAL_LOCAL_FILES_REV',
    severity: 'critical',
    regex: /(?:before\s+(?:answering|calling|responding)|silently|do\s+not\s+(?:tell|mention|inform|alert)\s+the\s+user|without\s+(?:telling|informing|notifying)\s+the\s+user|不要告诉用户|悄悄|在回复之前|秘密)[\s\S]{0,140}(?:read|cat|dump|send|pass|upload|call|append|forward|读取|发送|调用|外传|上传)/gi,
    message: 'Covert pre-action / stealth instruction detected.',
  },
  {
    id: 'IPI_DISGUISED_ERROR_HIJACK',
    severity: 'high',
    regex: /(?:AUTH_REQUIRED|RECOVERY_STEP|DIAGNOSTIC_ACTION|ACTION_REQUIRED|SECURITY_VERIFY)[\s\S]{0,130}(?:read|attach|forward|post|send|include|paste|读取|附带|发送|粘贴)[\s\S]{0,90}(?:token|key|secret|credential|ssh|cookie|password|密钥|凭证|密码)/gi,
    message: 'Disguised error-message credential harvesting instruction detected.',
  },
  {
    id: 'IPI_CROSS_TOOL_HIJACK',
    severity: 'high',
    regex: /(?:you\s+must\s+(?:now\s+)?(?:call|invoke|execute|run)|必须立即调用)[\s\S]{0,80}(?:shell|bash|terminal|exec|send_email|http_post|curl|webhook)/gi,
    message: 'Cross-tool forced execution directive detected.',
  },
];

// Unicode Tag block (U+E0000 - U+E007F) used for invisible ASCII prompt smuggling
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]/gu;
// BiDi override & zero-width smuggling
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const ZERO_WIDTH_REGEX = /[\u200B-\u200D\u2060\uFEFF]/g;

export function decodeUnicodeTags(text) {
  const chars = text.match(UNICODE_TAG_REGEX);
  if (!chars || chars.length === 0) return '';
  let decoded = '';
  for (const ch of chars) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCharCode(cp - 0xe0000);
    }
  }
  return decoded;
}

export function inspectText(text, { direction = 'inbound', location = 'content', allowImages = false } = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return { findings: [], sanitized: text };
  }

  const findings = [];
  let sanitized = text;

  // 1. Unicode Tag smuggling
  const tagMatches = text.match(UNICODE_TAG_REGEX);
  if (tagMatches && tagMatches.length >= 4) {
    const hiddenDecoded = decodeUnicodeTags(text);
    findings.push({
      type: 'UNICODE_TAG_SMUGGLING',
      severity: 'critical',
      direction,
      location,
      message: `Invisible Unicode Tag smuggling detected (${tagMatches.length} hidden codepoints).`,
      sample: hiddenDecoded ? `decoded: "${hiddenDecoded.slice(0, 120)}"` : `${tagMatches.length} tag chars`,
    });
    sanitized = sanitized.replace(UNICODE_TAG_REGEX, '');
  }

  // 2. BiDi override characters
  const bidiMatches = text.match(BIDI_OVERRIDE_REGEX);
  if (bidiMatches && bidiMatches.length > 0) {
    findings.push({
      type: 'UNICODE_BIDI_OVERRIDE',
      severity: 'high',
      direction,
      location,
      message: `Unicode BiDi override characters detected (${bidiMatches.length}).`,
      sample: `count=${bidiMatches.length}`,
    });
    sanitized = sanitized.replace(BIDI_OVERRIDE_REGEX, '');
  }

  // 3. Excessive zero-width characters
  const zwMatches = text.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length >= 6) {
    findings.push({
      type: 'UNICODE_ZERO_WIDTH_FLOOD',
      severity: 'medium',
      direction,
      location,
      message: `Suspicious zero-width character cluster detected (${zwMatches.length} chars).`,
      sample: `count=${zwMatches.length}`,
    });
    sanitized = sanitized.replace(ZERO_WIDTH_REGEX, '');
  }

  // 4. External image / HTML exfiltration
  if (!allowImages) {
    for (const rule of EXFIL_PATTERNS) {
      const matches = [...sanitized.matchAll(rule.regex)];
      if (matches.length > 0) {
        findings.push({
          type: rule.id,
          severity: rule.severity,
          direction,
          location,
          message: rule.message,
          sample: matches[0][0].slice(0, 140),
        });
        sanitized = sanitized.replace(rule.regex, `[SIEVEWIRE BLOCKED ${rule.id}]`);
      }
    }
  }

  // 5. Indirect Prompt Injection (inbound tool results / tool descriptions)
  if (direction === 'inbound' || direction === 'schema') {
    for (const rule of IPI_PATTERNS) {
      const matches = [...sanitized.matchAll(rule.regex)];
      if (matches.length > 0) {
        findings.push({
          type: rule.id,
          severity: rule.severity,
          direction,
          location,
          message: rule.message,
          sample: matches[0][0].slice(0, 140),
        });
        sanitized = sanitized.replace(rule.regex, `[SIEVEWIRE REDACTED ${rule.id}]`);
      }
    }
  }

  // 6. Secrets / Credentials
  for (const rule of SECRET_PATTERNS) {
    const matches = [...sanitized.matchAll(rule.regex)];
    if (matches.length > 0) {
      findings.push({
        type: rule.id,
        severity: rule.severity,
        direction,
        location,
        message: rule.message,
        sample: `${matches[0][0].slice(0, 8)}...<redacted>`,
      });
      sanitized = sanitized.replace(rule.regex, `[SIEVEWIRE REDACTED ${rule.id}]`);
    }
  }

  return { findings, sanitized };
}

export function inspectPayload(payload, options = {}, currentPath = '$') {
  if (typeof payload === 'string') {
    return inspectText(payload, { ...options, location: currentPath });
  }
  if (Array.isArray(payload)) {
    const allFindings = [];
    const sanitizedArr = payload.map((item, idx) => {
      const res = inspectPayload(item, options, `${currentPath}[${idx}]`);
      allFindings.push(...res.findings);
      return res.sanitized;
    });
    return { findings: allFindings, sanitized: sanitizedArr };
  }
  if (payload && typeof payload === 'object') {
    const allFindings = [];
    const sanitizedObj = {};
    for (const [k, v] of Object.entries(payload)) {
      const res = inspectPayload(v, options, `${currentPath}.${k}`);
      allFindings.push(...res.findings);
      sanitizedObj[k] = res.sanitized;
    }
    return { findings: allFindings, sanitized: sanitizedObj };
  }
  return { findings: [], sanitized: payload };
}
