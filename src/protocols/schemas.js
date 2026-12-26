import { signPayload, verifyPayloadSignature } from '../crypto/ed25519.js';

/**
 * Builds and validates artifacts conforming to:
 * 1. A2A v1.0 Agent Card (`/.well-known/agent-card.json`)
 * 2. MCP Server Discovery Card (`/.well-known/mcp/server.json`)
 * 3. WWAW MVP Profile 0.3 (`agent-manifest.json` + `.network.json`)
 * 4. NANDA-style signed AgentFacts assertion
 */

export function buildA2AAgentCard({
  name,
  description,
  version = '1.0.0',
  providerOrg = 'AgenticTrustMesh Open Source',
  providerUrl = 'https://agentic-trust-mesh.pages.dev',
  endpointUrl,
  protocolBinding = 'HTTP+JSON',
  streaming = false,
  pushNotifications = false,
  defaultInputModes = ['application/json', 'text/plain'],
  defaultOutputModes = ['application/json'],
  skills,
  identity
}) {
  const card = {
    name,
    description,
    version,
    provider: {
      organization: providerOrg,
      url: providerUrl
    },
    supportedInterfaces: [
      {
        url: endpointUrl,
        protocolBinding,
        protocolVersion: '1.0'
      }
    ],
    capabilities: {
      streaming,
      pushNotifications
    },
    defaultInputModes,
    defaultOutputModes,
    skills
  };

  if (identity) {
    card.extensions = {
      'nanda:identity': {
        did: identity.did,
        keyId: identity.keyId,
        algorithm: identity.algorithm,
        publicKey: identity.publicKeyB64
      }
    };
  }

  return card;
}

export function validateA2AAgentCard(card) {
  const errors = [];
  if (!card || typeof card !== 'object') return { valid: false, errors: ['Card must be an object'] };

  // Strict A2A v1.0 check: reject deprecated top-level v0.3 fields.
  for (const deprecated of ['url', 'protocolVersion', 'preferredTransport']) {
    if (deprecated in card) {
      errors.push(`Deprecated v0.3 field '${deprecated}' must be omitted in A2A v1.0`);
    }
  }

  for (const field of ['name', 'description', 'version']) {
    if (typeof card[field] !== 'string' || card[field].trim().length === 0) {
      errors.push(`Missing or empty required field '${field}'`);
    }
  }

  if (!Array.isArray(card.supportedInterfaces) || card.supportedInterfaces.length === 0) {
    errors.push('supportedInterfaces must be a non-empty array');
  } else {
    const validBindings = new Set(['JSONRPC', 'GRPC', 'HTTP+JSON']);
    card.supportedInterfaces.forEach((iface, idx) => {
      if (!iface || typeof iface.url !== 'string' || !iface.url.startsWith('http')) {
        errors.push(`supportedInterfaces[${idx}].url must be an http(s) URL`);
      }
      if (!validBindings.has(iface?.protocolBinding)) {
        errors.push(`supportedInterfaces[${idx}].protocolBinding must be JSONRPC, GRPC, or HTTP+JSON`);
      }
      if (iface?.protocolVersion !== '1.0') {
        errors.push(`supportedInterfaces[${idx}].protocolVersion must be '1.0'`);
      }
    });
  }

  if (!card.capabilities || typeof card.capabilities.streaming !== 'boolean' || typeof card.capabilities.pushNotifications !== 'boolean') {
    errors.push('capabilities.streaming and capabilities.pushNotifications must be booleans');
  }

  if (!Array.isArray(card.defaultInputModes) || card.defaultInputModes.length === 0) {
    errors.push('defaultInputModes must be a non-empty array');
  }
  if (!Array.isArray(card.defaultOutputModes) || card.defaultOutputModes.length === 0) {
    errors.push('defaultOutputModes must be a non-empty array');
  }

  if (!Array.isArray(card.skills) || card.skills.length === 0) {
    errors.push('skills must be a non-empty array');
  } else {
    card.skills.forEach((skill, idx) => {
      for (const sf of ['id', 'name', 'description']) {
        if (typeof skill?.[sf] !== 'string' || skill[sf].trim().length === 0) {
          errors.push(`skills[${idx}].${sf} must be a non-empty string`);
        }
      }
      if (!Array.isArray(skill?.tags) || skill.tags.length === 0 || skill.tags.some((t) => typeof t !== 'string' || !t.trim())) {
        errors.push(`skills[${idx}].tags must be a non-empty array of strings`);
      }
    });
  }

  return { valid: errors.length === 0, errors };
}

export function buildMcpServerCard({
  name,
  version = '1.0.0',
  description,
  endpointUrl,
  tools,
  identity
}) {
  return {
    schemaVersion: '2025-06-18',
    name,
    version,
    description,
    transport: {
      type: 'streamable-http',
      url: endpointUrl
    },
    authentication: {
      type: 'ed25519-capability-signature',
      keyId: identity?.keyId || null
    },
    capabilities: {
      tools: { listChanged: false },
      resources: { subscribe: false }
    },
    tools
  };
}

export function validateMcpServerCard(card) {
  const errors = [];
  if (!card || typeof card !== 'object') return { valid: false, errors: ['MCP card must be an object'] };
  for (const field of ['schemaVersion', 'name', 'version', 'description']) {
    if (typeof card[field] !== 'string' || !card[field].trim()) {
      errors.push(`Missing required field '${field}'`);
    }
  }
  if (!card.transport?.type || !card.transport?.url) {
    errors.push('transport.type and transport.url are required');
  }
  if (!Array.isArray(card.tools) || card.tools.length === 0) {
    errors.push('tools must be a non-empty array');
  } else {
    card.tools.forEach((tool, idx) => {
      if (typeof tool?.name !== 'string' || !tool.name.trim()) {
        errors.push(`tools[${idx}].name is required`);
      }
      if (typeof tool?.description !== 'string' || !tool.description.trim()) {
        errors.push(`tools[${idx}].description is required`);
      }
      if (!tool?.inputSchema || tool.inputSchema.type !== 'object') {
        errors.push(`tools[${idx}].inputSchema must be a JSON Schema object`);
      }
    });
  }
  return { valid: errors.length === 0, errors };
}

export function validateWwawManifest(manifest) {
  const errors = [];
  if (!manifest || typeof manifest !== 'object') {
    return { valid: false, errors: ['Manifest must be an object'] };
  }
  if (manifest.profile !== 'wwaw-mvp-0.3') {
    errors.push("profile must be 'wwaw-mvp-0.3'");
  }
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    errors.push('networks must be a non-empty array');
  } else {
    manifest.networks.forEach((net, idx) => {
      if (!net?.name || typeof net.name !== 'string') {
        errors.push(`networks[${idx}].name is required`);
      }
      if (!net?.front_agent || typeof net.front_agent !== 'string') {
        errors.push(`networks[${idx}].front_agent is required`);
      }
      if (!net?.network_json || typeof net.network_json !== 'string') {
        errors.push(`networks[${idx}].network_json is required`);
      }
    });
  }
  if (!manifest.peer_policy || typeof manifest.peer_policy.mode !== 'string') {
    errors.push('peer_policy.mode is required');
  }
  if (!Array.isArray(manifest.allowed_peers)) {
    errors.push('allowed_peers must be an array');
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Issues a signed NANDA-style AgentFacts document bound to an Ed25519 identity.
 */
export function issueSignedAgentFacts({
  identity,
  displayName,
  role,
  endpointUrl,
  agentCardUrl,
  mcpCardUrl,
  capabilities,
  skillTags,
  pricing = { mode: 'free' },
  securityAttestations = ['ed25519-identity', 'prompt-injection-firewall', 'ssrf-allowlist', 'replay-guard'],
  issuedAt = Date.now(),
  ttlMs = 24 * 60 * 60 * 1000
}) {
  const facts = {
    schema: 'nanda.agent-facts/v1',
    agentId: identity.agentId,
    did: identity.did,
    keyId: identity.keyId,
    algorithm: identity.algorithm,
    publicKey: identity.publicKeyB64,
    displayName,
    role,
    endpoints: {
      task: endpointUrl,
      a2aCard: agentCardUrl,
      mcpCard: mcpCardUrl
    },
    capabilities,
    skillTags,
    pricing,
    securityAttestations,
    issuedAt,
    expiresAt: issuedAt + ttlMs
  };
  const signature = signPayload(facts, identity.privateKey);
  return { facts, signature };
}

export function verifySignedAgentFacts(record, nowMs = Date.now()) {
  if (!record || typeof record !== 'object' || !record.facts || typeof record.signature !== 'string') {
    return { valid: false, code: 'MALFORMED_FACTS', reason: 'AgentFacts record is missing facts or signature.' };
  }
  const { facts, signature } = record;
  if (facts.schema !== 'nanda.agent-facts/v1' || facts.algorithm !== 'Ed25519') {
    return { valid: false, code: 'UNSUPPORTED_SCHEMA', reason: 'Only nanda.agent-facts/v1 with Ed25519 is accepted.' };
  }
  if (typeof facts.expiresAt !== 'number' || facts.expiresAt <= nowMs) {
    return { valid: false, code: 'FACTS_EXPIRED', reason: 'AgentFacts assertion has expired.' };
  }
  if (typeof facts.issuedAt !== 'number' || facts.issuedAt > nowMs + 60_000) {
    return { valid: false, code: 'FACTS_NOT_YET_VALID', reason: 'AgentFacts issuedAt is in the future.' };
  }
  const sigOk = verifyPayloadSignature(facts, signature, facts.publicKey);
  if (!sigOk) {
    return { valid: false, code: 'INVALID_SIGNATURE', reason: 'Ed25519 signature verification failed.' };
  }
  return { valid: true, code: 'OK' };
}
