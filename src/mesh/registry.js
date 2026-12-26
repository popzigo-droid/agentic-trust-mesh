import {
  validateA2AAgentCard,
  validateMcpServerCard,
  verifySignedAgentFacts
} from '../protocols/schemas.js';

/**
 * Decentralized NANDA-style discovery registry that stores only
 * cryptographically verified AgentFacts alongside validated A2A v1.0
 * and MCP discovery cards.
 */
export class AgentRegistry {
  constructor() {
    this.entries = new Map();
  }

  register({ signedFacts, agentCard, mcpCard }, nowMs = Date.now()) {
    const factsCheck = verifySignedAgentFacts(signedFacts, nowMs);
    if (!factsCheck.valid) {
      throw new Error(`Registry rejected AgentFacts (${factsCheck.code}): ${factsCheck.reason}`);
    }

    const a2aCheck = validateA2AAgentCard(agentCard);
    if (!a2aCheck.valid) {
      throw new Error(`Registry rejected A2A AgentCard: ${a2aCheck.errors.join('; ')}`);
    }

    const mcpCheck = validateMcpServerCard(mcpCard);
    if (!mcpCheck.valid) {
      throw new Error(`Registry rejected MCP ServerCard: ${mcpCheck.errors.join('; ')}`);
    }

    const cardKeyId = agentCard.extensions?.['nanda:identity']?.keyId;
    if (cardKeyId && cardKeyId !== signedFacts.facts.keyId) {
      throw new Error('Registry rejected mismatched keyId between AgentCard and AgentFacts');
    }

    const record = {
      agentId: signedFacts.facts.agentId,
      signedFacts,
      agentCard,
      mcpCard,
      registeredAt: nowMs
    };
    this.entries.set(record.agentId, record);
    return record;
  }

  get(agentId) {
    return this.entries.get(agentId) || null;
  }

  discover({ skillTag = null, capability = null } = {}, nowMs = Date.now()) {
    const results = [];
    for (const record of this.entries.values()) {
      const check = verifySignedAgentFacts(record.signedFacts, nowMs);
      if (!check.valid) continue;
      const { facts } = record.signedFacts;
      if (skillTag && !facts.skillTags.includes(skillTag)) continue;
      if (capability && !facts.capabilities.includes(capability)) continue;
      results.push(record);
    }
    return results;
  }

  listPublicSummaries() {
    return Array.from(this.entries.values()).map((r) => ({
      agentId: r.agentId,
      displayName: r.signedFacts.facts.displayName,
      role: r.signedFacts.facts.role,
      did: r.signedFacts.facts.did,
      keyId: r.signedFacts.facts.keyId,
      algorithm: r.signedFacts.facts.algorithm,
      capabilities: r.signedFacts.facts.capabilities,
      skillTags: r.signedFacts.facts.skillTags,
      pricing: r.signedFacts.facts.pricing,
      endpoints: r.signedFacts.facts.endpoints,
      securityAttestations: r.signedFacts.facts.securityAttestations,
      expiresAt: r.signedFacts.facts.expiresAt
    }));
  }
}
