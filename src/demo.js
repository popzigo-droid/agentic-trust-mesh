import { runThreeAgentDemo } from './mesh/agents.js';

const outcome = runThreeAgentDemo();

console.log('=== AgenticTrustMesh — Live 3-Agent Open Agentic Web Demo ===');
for (const s of outcome.steps) {
  console.log(`[${s.status}] Step ${s.step}: ${s.name}`);
}
console.log(`Manifest compliance score : ${outcome.manifestScore}/100`);
console.log(`x402 sandbox receipt      : ${outcome.paymentReceipt.receiptId} (${outcome.paymentReceipt.amount} ${outcome.paymentReceipt.asset}, ${outcome.paymentReceipt.settlementMode})`);
console.log(`Verifier attestation      : ${outcome.attestation.verdict}`);
console.log(`Audit hash-chain entries  : ${outcome.auditIntegrity.count} (valid=${outcome.auditIntegrity.valid})`);
console.log(`Audit chain head SHA-256  : ${outcome.auditIntegrity.headHash}`);

if (!outcome.ok) {
  process.exitCode = 1;
}
