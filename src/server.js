import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ReplayGuard } from './crypto/ed25519.js';
import { scanPromptInjection, validateSafeUrl } from './security/firewall.js';
import { buildPaymentRequiredChallenge, verifyPaymentSignatureHeader } from './protocols/x402.js';
import { createTrustMeshCluster, runThreeAgentDemo } from './mesh/agents.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8'
};

function applySecurityHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, PAYMENT-SIGNATURE, X-Agent-Id');
  res.setHeader('Access-Control-Expose-Headers', 'PAYMENT-REQUIRED, PAYMENT-RESPONSE');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' https:; img-src 'self' data:"
  );
}

function sendJson(res, status, data, extraHeaders = {}) {
  applySecurityHeaders(res);
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data, null, 2));
}

function readJsonBody(req, maxBytes = 65_536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res, reqPath) {
  const cleanPath = reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.resolve(PUBLIC_DIR, `.${path.normalize(cleanPath)}`);
  if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    return false;
  }
  const ext = path.extname(resolved).toLowerCase();
  applySecurityHeaders(res);
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
  fs.createReadStream(resolved).pipe(res);
  return true;
}

export function createTrustMeshServer({ port = 0, host = '127.0.0.1' } = {}) {
  const serverBaseUrl = `http://${host}:${port || 8787}`;
  const cluster = createTrustMeshCluster({ baseUrl: serverBaseUrl });
  const x402Replay = new ReplayGuard();

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || '/', `http://${req.headers.host || `${host}:${port || 8787}`}`);
      const pathname = reqUrl.pathname;

      if (req.method === 'OPTIONS') {
        applySecurityHeaders(res);
        res.writeHead(204);
        res.end();
        return;
      }

      if (req.method === 'GET' && pathname === '/.well-known/agent-card.json') {
        sendJson(res, 200, cluster.cards.orchestrator.a2a);
        return;
      }

      if (req.method === 'GET' && pathname === '/.well-known/mcp/server.json') {
        sendJson(res, 200, cluster.cards.orchestrator.mcp);
        return;
      }

      if (req.method === 'GET' && pathname === '/.well-known/agent-facts.json') {
        sendJson(res, 200, {
          schema: 'nanda.agent-facts-bundle/v1',
          agents: [
            cluster.cards.orchestrator.facts,
            cluster.cards.compliance.facts,
            cluster.cards.verifier.facts
          ]
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'ok',
          service: 'AgenticTrustMesh',
          profile: 'wwaw-mvp-0.3',
          protocols: ['WWAW-0.3', 'A2A-1.0', 'MCP-2025-06-18', 'NANDA-AgentFacts-v1', 'x402-v2-sandbox']
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/registry') {
        sendJson(res, 200, {
          count: cluster.registry.entries.size,
          agents: cluster.registry.listPublicSummaries()
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/run-demo') {
        const outcome = runThreeAgentDemo({ targetUrl: `${serverBaseUrl}/index.html` });
        sendJson(res, outcome.ok ? 200 : 500, outcome);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/firewall/inspect') {
        const body = await readJsonBody(req);
        const injection = scanPromptInjection(body.payload ?? '');
        const ssrf = body.url
          ? validateSafeUrl(String(body.url), { allowHttp: false, allowLoopbackInSandbox: false })
          : null;
        sendJson(res, 200, {
          allowed: injection.allowed && (!ssrf || ssrf.allowed),
          injection,
          ssrf
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/compliance/deep-audit') {
        const payHeader = req.headers['payment-signature'];
        const resource = `http://${req.headers.host || `${host}:${port || 8787}`}/api/compliance/deep-audit`;
        const payTo = cluster.identities.compliance.did;

        if (!payHeader || typeof payHeader !== 'string') {
          const ch = buildPaymentRequiredChallenge({
            resource,
            payTo,
            amountAtomic: 1000,
            description: 'Deep policy audit via x402 sandbox handshake'
          });
          sendJson(
            res,
            402,
            {
              error: 'PAYMENT_REQUIRED',
              message: 'Supply Ed25519-signed PAYMENT-SIGNATURE header to proceed (sandbox simulation).',
              challenge: ch.challenge
            },
            { [ch.headerName]: ch.headerValue }
          );
          return;
        }

        const verified = verifyPaymentSignatureHeader({
          headerValue: payHeader,
          expectedResource: resource,
          expectedPayTo: payTo,
          minAmountAtomic: 1000,
          replayGuard: x402Replay
        });

        if (!verified.valid) {
          sendJson(res, 402, { error: verified.code, message: verified.reason });
          return;
        }

        sendJson(
          res,
          200,
          {
            ok: true,
            auditType: 'deep-policy-audit',
            receipt: verified.receipt,
            checks: [
              { id: 'cors-enabled', passed: true },
              { id: 'nosniff-header', passed: true },
              { id: 'csp-header', passed: true },
              { id: 'x402-ed25519-verified', passed: true }
            ]
          },
          { [verified.responseHeaderName]: verified.responseHeaderValue }
        );
        return;
      }

      if (req.method === 'GET' && serveStatic(res, pathname)) {
        return;
      }

      sendJson(res, 404, { error: 'NOT_FOUND', path: pathname });
    } catch (err) {
      const code = err?.message === 'INVALID_JSON' ? 400 : err?.message === 'PAYLOAD_TOO_LARGE' ? 413 : 500;
      sendJson(res, code, { error: err?.message || 'INTERNAL_ERROR' });
    }
  });

  return { server, cluster, host };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createTrustMeshServer({ port, host });
  server.listen(port, host, () => {
    console.log(`AgenticTrustMesh server listening at http://${host}:${port}/`);
    console.log(`  WWAW manifest   : http://${host}:${port}/agent-manifest.json`);
    console.log(`  A2A AgentCard   : http://${host}:${port}/.well-known/agent-card.json`);
    console.log(`  MCP ServerCard  : http://${host}:${port}/.well-known/mcp/server.json`);
    console.log(`  NANDA Facts     : http://${host}:${port}/.well-known/agent-facts.json`);
  });
}
