import crypto from 'node:crypto';

/**
 * Deterministic RFC-8785-inspired canonical JSON serializer.
 * Sorts object keys lexicographically at every nesting level so that
 * cryptographic signatures remain stable across runtimes and key ordering.
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new TypeError('Non-finite numbers are not allowed in canonical JSON');
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
    return `{${entries.join(',')}}`;
  }
  throw new TypeError(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function sha256Hex(input) {
  const buf = typeof input === 'string' || input instanceof Uint8Array ? input : canonicalJson(input);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function toBase64Url(buffer) {
  return Buffer.from(buffer)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function fromBase64Url(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new TypeError('Expected non-empty base64url string');
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

/**
 * Generates an Ed25519 identity pair exported as SPKI/PKCS8 base64url strings
 * plus a short deterministic key identifier (`keyId`) and `did:key`-style label.
 */
export function generateAgentIdentity(agentId) {
  if (!agentId || typeof agentId !== 'string') {
    throw new TypeError('agentId must be a non-empty string');
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyDer = publicKey.export({ type: 'spki', format: 'der' });
  const privateKeyDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const publicKeyB64 = toBase64Url(publicKeyDer);
  const keyId = `ed25519:${sha256Hex(publicKeyDer).slice(0, 16)}`;
  const did = `did:web:mesh.local:agents:${agentId}#${keyId}`;

  return {
    agentId,
    algorithm: 'Ed25519',
    keyId,
    did,
    publicKeyB64,
    publicKey,
    privateKey,
    privateKeyB64: toBase64Url(privateKeyDer)
  };
}

export function publicKeyFromB64(publicKeyB64) {
  const der = fromBase64Url(publicKeyB64);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function signPayload(payload, privateKey) {
  const bytes = Buffer.from(canonicalJson(payload), 'utf8');
  const sig = crypto.sign(null, bytes, privateKey);
  return toBase64Url(sig);
}

export function verifyPayloadSignature(payload, signatureB64, publicKeyOrB64) {
  try {
    const publicKey =
      typeof publicKeyOrB64 === 'string' ? publicKeyFromB64(publicKeyOrB64) : publicKeyOrB64;
    const bytes = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = fromBase64Url(signatureB64);
    if (sig.length !== 64) {
      return false;
    }
    return crypto.verify(null, bytes, publicKey, sig);
  } catch {
    return false;
  }
}

export function randomNonce(byteLength = 16) {
  return toBase64Url(crypto.randomBytes(byteLength));
}

/**
 * Wraps a message body into a timestamped, nonce-protected, Ed25519-signed envelope.
 */
export function createSignedEnvelope(identity, targetAgentId, action, body, nowMs = Date.now()) {
  const envelopePayload = {
    version: '1.0',
    from: identity.agentId,
    keyId: identity.keyId,
    publicKey: identity.publicKeyB64,
    to: targetAgentId,
    action,
    nonce: randomNonce(16),
    timestamp: nowMs,
    body
  };
  const signature = signPayload(envelopePayload, identity.privateKey);
  return {
    payload: envelopePayload,
    signature,
    algorithm: 'Ed25519'
  };
}

/**
 * Replay protection vault with bounded TTL and maximum entry count.
 */
export class ReplayGuard {
  constructor({ maxSkewMs = 60_000, ttlMs = 120_000, maxEntries = 5_000 } = {}) {
    this.maxSkewMs = maxSkewMs;
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
    this.seen = new Map();
  }

  prune(nowMs) {
    for (const [k, exp] of this.seen.entries()) {
      if (exp <= nowMs) {
        this.seen.delete(k);
      }
    }
    while (this.seen.size >= this.maxEntries) {
      const oldest = this.seen.keys().next().value;
      if (oldest === undefined) break;
      this.seen.delete(oldest);
    }
  }

  checkAndConsume({ nonce, timestamp, senderId }, nowMs = Date.now()) {
    if (typeof nonce !== 'string' || nonce.length < 12) {
      return { ok: false, code: 'INVALID_NONCE', reason: 'Nonce must be at least 12 characters.' };
    }
    if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) {
      return { ok: false, code: 'INVALID_TIMESTAMP', reason: 'Timestamp must be a finite epoch ms number.' };
    }
    if (Math.abs(nowMs - timestamp) > this.maxSkewMs) {
      return {
        ok: false,
        code: 'TIMESTAMP_OUT_OF_WINDOW',
        reason: `Clock skew exceeds ${this.maxSkewMs}ms window.`
      };
    }
    this.prune(nowMs);
    const cacheKey = `${senderId || 'anon'}:${nonce}`;
    if (this.seen.has(cacheKey)) {
      return { ok: false, code: 'REPLAY_DETECTED', reason: 'Duplicate nonce detected within replay window.' };
    }
    this.seen.set(cacheKey, nowMs + this.ttlMs);
    return { ok: true, code: 'OK' };
  }
}

/**
 * Append-only SHA-256 hash chain for tamper-evident multi-agent audit logs.
 */
export class AuditLog {
  constructor() {
    this.entries = [];
  }

  append(eventType, details, nowIso = new Date().toISOString()) {
    const index = this.entries.length;
    const prevHash = index === 0 ? '0'.repeat(64) : this.entries[index - 1].entryHash;
    const record = {
      index,
      timestamp: nowIso,
      eventType,
      details,
      prevHash
    };
    const entryHash = sha256Hex(record);
    const committed = { ...record, entryHash };
    this.entries.push(committed);
    return committed;
  }

  verifyIntegrity() {
    for (let i = 0; i < this.entries.length; i += 1) {
      const e = this.entries[i];
      const expectedPrev = i === 0 ? '0'.repeat(64) : this.entries[i - 1].entryHash;
      if (e.prevHash !== expectedPrev) {
        return { valid: false, brokenAt: i, reason: 'prevHash mismatch' };
      }
      const { entryHash, ...rest } = e;
      if (sha256Hex(rest) !== entryHash) {
        return { valid: false, brokenAt: i, reason: 'entryHash mismatch' };
      }
    }
    return {
      valid: true,
      count: this.entries.length,
      headHash: this.entries.length ? this.entries[this.entries.length - 1].entryHash : '0'.repeat(64)
    };
  }
}
