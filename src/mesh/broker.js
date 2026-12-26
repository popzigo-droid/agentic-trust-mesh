import {
  AuditLog,
  ReplayGuard,
  verifyPayloadSignature
} from '../crypto/ed25519.js';
import {
  evaluateCapabilityGrant,
  scanPromptInjection,
  validateSafeUrl
} from '../security/firewall.js';
import {
  buildPaymentRequiredChallenge,
  verifyPaymentSignatureHeader
} from '../protocols/x402.js';

/**
 * Capability-signed MCP/A2A Broker enforcing:
 * 1. Verified Ed25519 identity registered in AgentRegistry
 * 2. Anti-replay timestamp + nonce validation
 * 3. Prompt-injection & SSRF policy firewall
 * 4. Least-privilege capability grants
 * 5. Optional x402 HTTP 402 payment handshake verification
 * 6. Tamper-evident SHA-256 audit hash chain
 */
export class TrustBroker {
  constructor({ registry, handlers = new Map(), replayGuard = new ReplayGuard(), auditLog = new AuditLog(), allowLoopbackInSandbox = true }) {
    this.registry = registry;
    this.handlers = handlers;
    this.replayGuard = replayGuard;
    this.auditLog = auditLog;
    this.allowLoopbackInSandbox = allowLoopbackInSandbox;
    this.activeChallenges = new Map();
  }

  registerHandler(agentId, action, { capability, priceAtomic = 0, handler }) {
    this.handlers.set(`${agentId}:${action}`, { capability, priceAtomic, handler });
  }

  dispatch(envelope, { grantedCapabilities = [], maxBudgetAtomic = 0, paymentSignatureHeader = null, nowMs = Date.now() } = {}) {
    const p = envelope?.payload;
    if (!p || typeof envelope?.signature !== 'string') {
      this.auditLog.append('ENVELOPE_REJECTED', { code: 'MALFORMED_ENVELOPE' });
      return { status: 400, ok: false, code: 'MALFORMED_ENVELOPE', reason: 'Missing envelope payload or signature.' };
    }

    // 1. Resolve sender identity from verified registry
    const senderRecord = this.registry.get(p.from);
    if (!senderRecord) {
      this.auditLog.append('AUTH_DENIED', { from: p.from, to: p.to, action: p.action, code: 'UNKNOWN_AGENT' });
      return { status: 403, ok: false, code: 'UNKNOWN_AGENT', reason: `Agent '${p.from}' is not verified in registry.` };
    }

    const registeredPubKey = senderRecord.signedFacts.facts.publicKey;
    if (p.publicKey !== registeredPubKey || p.keyId !== senderRecord.signedFacts.facts.keyId) {
      this.auditLog.append('AUTH_DENIED', { from: p.from, to: p.to, action: p.action, code: 'KEY_MISMATCH' });
      return { status: 403, ok: false, code: 'KEY_MISMATCH', reason: 'Envelope key does not match registered AgentFacts.' };
    }

    // 2. Cryptographic Ed25519 signature verification
    if (!verifyPayloadSignature(p, envelope.signature, registeredPubKey)) {
      this.auditLog.append('AUTH_DENIED', { from: p.from, to: p.to, action: p.action, code: 'INVALID_SIGNATURE' });
      return { status: 401, ok: false, code: 'INVALID_SIGNATURE', reason: 'Ed25519 signature check failed.' };
    }

    // 3. Anti-replay timestamp + nonce check
    const replayCheck = this.replayGuard.checkAndConsume(
      { nonce: p.nonce, timestamp: p.timestamp, senderId: p.from },
      nowMs
    );
    if (!replayCheck.ok) {
      this.auditLog.append('REPLAY_BLOCKED', { from: p.from, to: p.to, action: p.action, code: replayCheck.code });
      return { status: 409, ok: false, code: replayCheck.code, reason: replayCheck.reason };
    }

    // 4. Prompt-injection firewall
    const injectionCheck = scanPromptInjection(p.body);
    if (!injectionCheck.allowed) {
      this.auditLog.append('FIREWALL_BLOCKED_INJECTION', {
        from: p.from,
        to: p.to,
        action: p.action,
        riskScore: injectionCheck.riskScore,
        findings: injectionCheck.findings.map((f) => f.id)
      });
      return {
        status: 422,
        ok: false,
        code: 'PROMPT_INJECTION_BLOCKED',
        reason: 'Payload triggered inter-agent prompt-injection firewall.',
        firewall: injectionCheck
      };
    }

    // 5. SSRF check for any callbackUrl / targetUrl fields
    if (p.body && typeof p.body === 'object') {
      for (const field of ['callbackUrl', 'targetUrl', 'manifestUrl']) {
        if (typeof p.body[field] === 'string') {
          const urlCheck = validateSafeUrl(p.body[field], {
            allowHttp: this.allowLoopbackInSandbox,
            allowLoopbackInSandbox: this.allowLoopbackInSandbox
          });
          if (!urlCheck.allowed) {
            this.auditLog.append('FIREWALL_BLOCKED_SSRF', {
              from: p.from,
              to: p.to,
              action: p.action,
              field,
              code: urlCheck.code
            });
            return {
              status: 422,
              ok: false,
              code: 'SSRF_BLOCKED',
              reason: `Field '${field}' failed SSRF check: ${urlCheck.reason}`,
              ssrf: urlCheck
            };
          }
        }
      }
    }

    // 6. Handler lookup + capability grant check
    const route = this.handlers.get(`${p.to}:${p.action}`);
    if (!route) {
      return { status: 404, ok: false, code: 'ACTION_NOT_FOUND', reason: `No handler for ${p.to}:${p.action}` };
    }

    const capCheck = evaluateCapabilityGrant({
      grantedCapabilities,
      requiredCapability: route.capability,
      maxBudgetAtomic,
      requestedCostAtomic: route.priceAtomic
    });
    if (!capCheck.allowed) {
      this.auditLog.append('CAPABILITY_DENIED', {
        from: p.from,
        to: p.to,
        action: p.action,
        requiredCapability: route.capability,
        code: capCheck.code
      });
      return { status: 403, ok: false, code: capCheck.code, reason: capCheck.reason };
    }

    // 7. x402 payment handshake gate if route carries a price
    let paymentReceipt = null;
    if (route.priceAtomic > 0) {
      const resource = `a2a://${p.to}/${p.action}`;
      const targetRecord = this.registry.get(p.to);
      const payTo = targetRecord?.signedFacts.facts.did || `did:web:mesh.local:agents:${p.to}`;
      if (!paymentSignatureHeader) {
        const challengeObj = buildPaymentRequiredChallenge({
          resource,
          payTo,
          amountAtomic: route.priceAtomic,
          description: `Invoke ${p.to}:${p.action} (sandbox x402)`,
          nowMs
        });
        const challengeId = challengeObj.challenge.accepts[0].challengeId;
        this.activeChallenges.set(`${p.from}:${resource}`, challengeId);
        this.auditLog.append('X402_CHALLENGE_ISSUED', {
          from: p.from,
          to: p.to,
          action: p.action,
          amount: String(route.priceAtomic),
          challengeId
        });
        return {
          status: 402,
          ok: false,
          code: 'PAYMENT_REQUIRED',
          headers: { [challengeObj.headerName]: challengeObj.headerValue },
          challenge: challengeObj.challenge
        };
      }

      const expectedChallengeId = this.activeChallenges.get(`${p.from}:${resource}`) || null;
      const payVerify = verifyPaymentSignatureHeader({
        headerValue: paymentSignatureHeader,
        expectedResource: resource,
        expectedPayTo: payTo,
        minAmountAtomic: route.priceAtomic,
        expectedChallengeId,
        replayGuard: this.replayGuard,
        nowMs
      });
      if (!payVerify.valid) {
        this.auditLog.append('X402_PAYMENT_REJECTED', {
          from: p.from,
          to: p.to,
          action: p.action,
          code: payVerify.code
        });
        return { status: 402, ok: false, code: payVerify.code, reason: payVerify.reason };
      }
      this.activeChallenges.delete(`${p.from}:${resource}`);
      paymentReceipt = payVerify.receipt;
      this.auditLog.append('X402_PAYMENT_VERIFIED', {
        from: p.from,
        to: p.to,
        action: p.action,
        receiptId: paymentReceipt.receiptId,
        amount: paymentReceipt.amount
      });
    }

    // 8. Execute deterministic agent handler
    const result = route.handler(p.body, { from: p.from, keyId: p.keyId, paymentReceipt });
    const entry = this.auditLog.append('TASK_COMPLETED', {
      from: p.from,
      to: p.to,
      action: p.action,
      capability: route.capability,
      paymentReceiptId: paymentReceipt?.receiptId || null
    });

    return {
      status: 200,
      ok: true,
      code: 'OK',
      result,
      paymentReceipt,
      auditHash: entry.entryHash,
      headers: paymentReceipt
        ? { 'PAYMENT-RESPONSE': Buffer.from(JSON.stringify(paymentReceipt), 'utf8').toString('base64') }
        : {}
    };
  }
}
