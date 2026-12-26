import {
  randomNonce,
  sha256Hex,
  signPayload,
  verifyPayloadSignature
} from '../crypto/ed25519.js';

/**
 * Deterministic x402 (HTTP 402 Payment Required) handshake using Ed25519-signed
 * authorization proofs. Intended for local sandbox verification without real funds.
 */
export function buildPaymentRequiredChallenge({
  resource,
  payTo,
  amountAtomic,
  asset = 'USDC-SANDBOX',
  network = 'sandbox:ed25519-local-demo',
  scheme = 'exact',
  description = 'Paid agent capability invocation (sandbox)',
  nowMs = Date.now(),
  ttlMs = 60_000
}) {
  const challenge = {
    x402Version: 2,
    settlementMode: 'offline-deterministic-simulation',
    resource,
    description,
    accepts: [
      {
        scheme,
        network,
        asset,
        amount: String(amountAtomic),
        payTo,
        maxTimeoutSeconds: Math.floor(ttlMs / 1000),
        challengeId: randomNonce(12),
        issuedAt: nowMs,
        expiresAt: nowMs + ttlMs
      }
    ]
  };
  const headerValue = Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64');
  return { status: 402, challenge, headerName: 'PAYMENT-REQUIRED', headerValue };
}

export function decodePaymentRequiredHeader(headerValue) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    throw new Error('Missing PAYMENT-REQUIRED header');
  }
  const jsonText = Buffer.from(headerValue.trim(), 'base64').toString('utf8');
  return JSON.parse(jsonText);
}

export function createPaymentSignatureHeader({
  payerIdentity,
  challenge,
  maxBudgetAtomic,
  nowMs = Date.now()
}) {
  const term = challenge?.accepts?.[0];
  if (!term) {
    throw new Error('Invalid x402 challenge: missing accepts[0]');
  }
  const amount = BigInt(term.amount);
  if (amount > BigInt(maxBudgetAtomic)) {
    throw new Error(`x402 amount ${amount} exceeds caller max budget ${maxBudgetAtomic}`);
  }
  const authorization = {
    x402Version: 2,
    settlementMode: 'offline-deterministic-simulation',
    payer: payerIdentity.did,
    payerAgentId: payerIdentity.agentId,
    payerKeyId: payerIdentity.keyId,
    payerPublicKey: payerIdentity.publicKeyB64,
    resource: challenge.resource,
    scheme: term.scheme,
    network: term.network,
    asset: term.asset,
    amount: term.amount,
    payTo: term.payTo,
    challengeId: term.challengeId,
    nonce: randomNonce(16),
    signedAt: nowMs
  };
  const signature = signPayload(authorization, payerIdentity.privateKey);
  const envelope = { authorization, signature, algorithm: 'Ed25519' };
  const headerValue = Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64');
  return { envelope, headerName: 'PAYMENT-SIGNATURE', headerValue };
}

export function verifyPaymentSignatureHeader({
  headerValue,
  expectedResource,
  expectedPayTo,
  minAmountAtomic,
  expectedChallengeId = null,
  replayGuard = null,
  nowMs = Date.now()
}) {
  let envelope;
  try {
    const jsonText = Buffer.from(headerValue.trim(), 'base64').toString('utf8');
    envelope = JSON.parse(jsonText);
  } catch {
    return { valid: false, code: 'MALFORMED_PAYMENT_HEADER', reason: 'Cannot decode PAYMENT-SIGNATURE header.' };
  }

  const auth = envelope?.authorization;
  const sig = envelope?.signature;
  if (!auth || typeof sig !== 'string' || envelope.algorithm !== 'Ed25519') {
    return { valid: false, code: 'INVALID_PAYMENT_ENVELOPE', reason: 'Missing authorization or Ed25519 signature.' };
  }

  if (auth.resource !== expectedResource) {
    return { valid: false, code: 'RESOURCE_MISMATCH', reason: 'Payment authorization resource mismatch.' };
  }
  if (auth.payTo !== expectedPayTo) {
    return { valid: false, code: 'PAYEE_MISMATCH', reason: 'Payment authorization payTo mismatch.' };
  }
  if (expectedChallengeId && auth.challengeId !== expectedChallengeId) {
    return { valid: false, code: 'CHALLENGE_MISMATCH', reason: 'Payment authorization challengeId mismatch.' };
  }

  let amountBig;
  try {
    amountBig = BigInt(auth.amount);
  } catch {
    return { valid: false, code: 'INVALID_AMOUNT', reason: 'Payment amount must be an integer string.' };
  }
  if (amountBig < BigInt(minAmountAtomic)) {
    return { valid: false, code: 'INSUFFICIENT_PAYMENT', reason: `Authorized ${amountBig} < required ${minAmountAtomic}.` };
  }

  if (!verifyPayloadSignature(auth, sig, auth.payerPublicKey)) {
    return { valid: false, code: 'INVALID_PAYMENT_SIGNATURE', reason: 'Ed25519 signature invalid.' };
  }

  if (replayGuard) {
    const replay = replayGuard.checkAndConsume(
      { nonce: auth.nonce, timestamp: auth.signedAt, senderId: `x402:${auth.payerAgentId}` },
      nowMs
    );
    if (!replay.ok) {
      return { valid: false, code: replay.code, reason: replay.reason };
    }
  }

  const receipt = {
    x402Version: 2,
    settled: true,
    settlementMode: 'offline-deterministic-simulation',
    receiptId: `rcpt_${sha256Hex(auth).slice(0, 20)}`,
    payer: auth.payer,
    payTo: auth.payTo,
    amount: auth.amount,
    asset: auth.asset,
    network: auth.network,
    resource: auth.resource,
    challengeId: auth.challengeId,
    settledAt: nowMs
  };
  return {
    valid: true,
    code: 'OK',
    receipt,
    responseHeaderName: 'PAYMENT-RESPONSE',
    responseHeaderValue: Buffer.from(JSON.stringify(receipt), 'utf8').toString('base64')
  };
}
