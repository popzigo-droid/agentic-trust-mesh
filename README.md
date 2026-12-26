# AgenticTrustMesh

**Zero-dependency trust, discovery, capability-firewall, and x402 handshake layer for the Open Agentic Web.**

Built for the **Open Agentic Web Challenge** (`https://cognizant-agenticweb.devpost.com/`), **AgenticTrustMesh** solves the core trust gap of an open multi-agent web: when independent browser and server agents discover each other across domains, how do they verify *identity*, prevent *prompt injection and SSRF*, enforce *least-privilege capabilities*, and negotiate *micro-payments* without relying on a closed platform?

- **Live Demo (Cloudflare Pages, WWAW MVP 0.3 browser runtime):** `https://agentic-trust-mesh.pages.dev`
- **Live Discovery Manifests:** `/agent-manifest.json` · `/.well-known/agent-card.json` · `/.well-known/mcp/server.json` · `/networks/trust-mesh.network.json`

---

## Standards Supported

| Standard | Artifact / Endpoint | Role |
| :--- | :--- | :--- |
| **WWAW MVP Profile 0.3** (`cognizant-ai-labs/agentic-web`) | `/agent-manifest.json` + `/networks/trust-mesh.network.json` + `/runtime.js` | Data-only portable network graph + browser runtime + optional BYOK (Mozilla Otari compatible) |
| **A2A v1.0** | `/.well-known/agent-card.json` | Strict v1.0 AgentCard (`supportedInterfaces`, non-empty `tags`, no deprecated v0.3 top-level fields) |
| **MCP Discovery (`2025-06-18`)** | `/.well-known/mcp/server.json` | Tool schemas and streamable-http transport metadata |
| **NANDA-Style `AgentFacts`** | `/.well-known/agent-facts.json` | Ed25519-signed capability, DID, endpoint, pricing, and expiry assertions |
| **x402 v2 Handshake** | `HTTP 402` + `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` | Deterministic **offline sandbox simulation** using Ed25519 authorization proofs (no real funds) |

---

## Architecture

```text
Browser / Static Open Agentic Site (public/)
  ├── agent-manifest.json          (WWAW MVP 0.3 index, peer_policy, BYOK Otari slot)
  ├── networks/trust-mesh.network.json
  ├── .well-known/agent-card.json  (A2A v1.0)
  ├── .well-known/mcp/server.json  (MCP)
  └── runtime.js                   (WebCrypto Ed25519/ECDSA + offline firewall fallback)
                 │
                 ▼ (optional live broker mode via Node.js >=22)
Node.js Zero-Dependency TrustBroker (src/)
  ├── crypto/ed25519.js     Canonical JSON, Ed25519 sign/verify, ReplayGuard, AuditLog SHA-256 chain
  ├── security/firewall.js  Prompt-injection detector (NFKC, zero-width strip, URI decode), SSRF CIDR guard
  ├── protocols/schemas.js  Strict validators for WWAW 0.3, A2A v1.0, MCP, NANDA AgentFacts
  ├── protocols/x402.js     HTTP 402 challenge, Ed25519 payment signature, receipt verification
  └── mesh/
        ├── registry.js     Cryptographic AgentFacts registry & tag/capability discovery
        ├── broker.js       8-step dispatch pipeline (identity → sig → replay → firewall → cap → x402 → exec → audit)
        └── agents.js       OrchestratorAgent + ComplianceAgent + VerifierAgent
```

---

## Quick Start (Zero Dependencies, `$0` API Keys)

Requires **Node.js `>=22.0.0`** (tested on Node.js `v24`). No `npm install` needed.

```bash
# 1. Run the 36-test unit, security & HTTP E2E suite
npm test

# 2. Run the deterministic 3-agent CLI demo (< 1 second)
npm run demo

# 3. Start the live interactive Open Agentic Website + well-known endpoints
npm start
# Open http://127.0.0.1:8787/
```

### Static Hosting (GitHub Pages / Cloudflare Pages)

Upload the contents of `public/` (including `public/_headers` for CORS and strict CSP) as a static site — e.g. live at `https://agentic-trust-mesh.pages.dev`. `public/runtime.js` automatically detects the absence of a JSON broker backend (safely handling static SPA HTML fallbacks) and switches to pure **browser-native WWAW MVP 0.3 standalone mode** using WebCrypto (`Ed25519`, with automatic `ECDSA P-256` fallback on older browsers) and the client-side firewall.

---

## Security & Trust Model

1. **Zero Secret Leaks & Zero External Calls by Default:** No paid API keys, telemetry, or external CDNs are required. Optional Mozilla Otari / OpenAI-compatible BYOK configuration stays strictly in browser session memory.
2. **Ed25519 Over Canonical JSON:** All `AgentFacts`, inter-agent envelopes, audit reports, countersignatures, and x402 payment authorizations are signed over lexicographically canonicalized JSON.
3. **Anti-Replay Vault:** Every envelope and x402 header requires a nonce (`>=12` chars) and timestamp within the clock-skew window. Duplicate nonces fail with `REPLAY_DETECTED`.
4. **Prompt-Injection & SSRF Firewall:** Nested JSON inspection strips zero-width Unicode tricks and double-decodes URI escapes before matching injection/exfiltration rules. Outbound URLs block `file://`, embedded credentials, loopback, link-local cloud metadata (`169.254.169.254`), RFC 1918 private IPv4 ranges, and reserved IPv6 ranges.
5. **Tamper-Evident Audit Chain:** Every allow/deny, x402 challenge/receipt, and task execution appends a `SHA-256` hash-chained record.

### Explicit Sandbox Disclosure

The `x402` flow uses `network: "sandbox:ed25519-local-demo"` and `settlementMode: "offline-deterministic-simulation"`. No real money, wallet keys, or blockchain transactions are executed.

---

## License

Released under the [MIT License](./LICENSE).
