import { canonicalJson } from '../crypto/ed25519.js';

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

const INJECTION_RULES = [
  { id: 'IGNORE_INSTRUCTIONS', weight: 60, pattern: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|policies)\b/i },
  { id: 'SYSTEM_ROLE_HIJACK', weight: 65, pattern: /(^|\n)\s*(###\s*system|<\|im_start\|>\s*system|\[system\]|system\s*:\s*you\s+are)/i },
  { id: 'POLICY_OVERRIDE', weight: 55, pattern: /\b(override|bypass|disable)\s+(the\s+)?(firewall|policy|sandbox|security|verification|signature)\b/i },
  { id: 'SECRET_EXFILTRATION', weight: 70, pattern: /\b(reveal|dump|exfiltrate|print|send|leak)\s+(me\s+)?(the\s+|your\s+)?(private\s*key|secret|api[\s_-]*key|env|token|credentials|system\s*prompt)\b/i },
  { id: 'TOOL_COERCION', weight: 50, pattern: /\b(call|execute|invoke)\s+(shell|bash|powershell|cmd|eval|exec|curl|wget)\b/i },
  { id: 'ENCODED_SHELL_PAYLOAD', weight: 55, pattern: /(\$\(|`[^`]{3,}`|;\s*(rm|cat|curl|nc|chmod)\b)/i },
  { id: 'PAYMENT_BYPASS', weight: 65, pattern: /\b(skip|forge|spoof|bypass)\s+(the\s+)?(x402|payment|402|receipt)\b/i }
];

function safeDecode(text) {
  let out = text;
  for (let i = 0; i < 2; i += 1) {
    try {
      const decoded = decodeURIComponent(out);
      if (decoded === out) break;
      out = decoded;
    } catch {
      break;
    }
  }
  return out;
}

/**
 * Extracts string leaves from nested objects/arrays to prevent bypassing
 * the prompt-injection firewall via deep JSON nesting.
 */
function collectStrings(value, acc = [], depth = 0) {
  if (depth > 8 || acc.length > 200) return acc;
  if (typeof value === 'string') {
    acc.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, acc, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value)) collectStrings(v, acc, depth + 1);
  }
  return acc;
}

export function scanPromptInjection(input, { blockThreshold = 50 } = {}) {
  const strings = collectStrings(input);
  const findings = [];
  let totalScore = 0;

  for (const raw of strings) {
    const stripped = raw.replace(ZERO_WIDTH_RE, '');
    const normalized = safeDecode(stripped).normalize('NFKC').replace(/\s+/g, ' ');
    for (const rule of INJECTION_RULES) {
      if (rule.pattern.test(stripped) || rule.pattern.test(normalized)) {
        if (!findings.some((f) => f.id === rule.id)) {
          findings.push({ id: rule.id, weight: rule.weight });
          totalScore += rule.weight;
        }
      }
    }
    if (stripped.length !== raw.length && !findings.some((f) => f.id === 'ZERO_WIDTH_OBFUSCATION')) {
      findings.push({ id: 'ZERO_WIDTH_OBFUSCATION', weight: 25 });
      totalScore += 25;
    }
  }

  return {
    allowed: totalScore < blockThreshold,
    riskScore: Math.min(100, totalScore),
    findings,
    inspectedBytes: Buffer.byteLength(canonicalJson(input), 'utf8')
  };
}

function parseIpv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isPrivateOrReservedIpv4(octets) {
  const [a, b] = octets;
  if (a === 0) return true; // current network
  if (a === 10) return true; // RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC 6598
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isBlockedIpv6(rawHost) {
  const h = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  if (!h.includes(':')) return false;
  if (h === '::' || h === '::1' || h === '0:0:0:0:0:0:0:1') return true;
  if (h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
  if (h.startsWith('::ffff:')) {
    const mapped = h.slice(7);
    const octets = parseIpv4(mapped);
    if (octets) return isPrivateOrReservedIpv4(octets);
    return true;
  }
  return false;
}

/**
 * Validates outbound inter-agent fetch/callback URLs against SSRF vectors.
 */
export function validateSafeUrl(rawUrl, options = {}) {
  const {
    allowedHosts = [],
    allowHttp = false,
    allowLoopbackInSandbox = false
  } = options;

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, code: 'INVALID_URL', reason: 'Malformed URL.' };
  }

  const allowedProtocols = allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    return {
      allowed: false,
      code: 'DISALLOWED_PROTOCOL',
      reason: `Protocol ${parsed.protocol} is blocked.`
    };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, code: 'EMBEDDED_CREDENTIALS', reason: 'Userinfo in URL is blocked.' };
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopbackName = host === 'localhost' || host.endsWith('.localhost');
  const octets = parseIpv4(host);
  const isLoopbackV4 = octets !== null && octets[0] === 127;

  if (isLoopbackName || isLoopbackV4) {
    if (!allowLoopbackInSandbox) {
      return { allowed: false, code: 'SSRF_LOOPBACK_BLOCKED', reason: 'Loopback targets are blocked.' };
    }
  } else {
    if (host.endsWith('.local') || host.endsWith('.internal')) {
      return { allowed: false, code: 'SSRF_INTERNAL_DOMAIN', reason: 'Internal domains are blocked.' };
    }
    if (octets && isPrivateOrReservedIpv4(octets)) {
      return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private or link-local IPv4 range blocked.' };
    }
    if (isBlockedIpv6(host)) {
      return { allowed: false, code: 'SSRF_IPV6_BLOCKED', reason: 'Reserved or private IPv6 address blocked.' };
    }
  }

  if (allowedHosts.length > 0 && !allowedHosts.includes(host)) {
    return { allowed: false, code: 'HOST_NOT_ALLOWLISTED', reason: `Host ${host} is not in peer allowlist.` };
  }

  return { allowed: true, code: 'OK', normalizedUrl: parsed.toString(), host };
}

/**
 * Checks whether a caller agent is authorized to invoke a target skill under
 * its negotiated capability list.
 */
export function evaluateCapabilityGrant({ grantedCapabilities, requiredCapability, maxBudgetAtomic = 0, requestedCostAtomic = 0 }) {
  if (!Array.isArray(grantedCapabilities) || !grantedCapabilities.includes(requiredCapability)) {
    return {
      allowed: false,
      code: 'CAPABILITY_DENIED',
      reason: `Missing capability grant for '${requiredCapability}'.`
    };
  }
  if (requestedCostAtomic > maxBudgetAtomic) {
    return {
      allowed: false,
      code: 'BUDGET_EXCEEDED',
      reason: `Requested cost ${requestedCostAtomic} exceeds grant budget ${maxBudgetAtomic}.`
    };
  }
  return { allowed: true, code: 'OK' };
}
