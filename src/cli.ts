/** Synthetic end-to-end demo of the yard signed-policy authority checker.
 * "Proof-Carrying Authority Compiler" is a research name only; this
 * compiles to no Cedar/UCAN/Solana target and integrates with no live
 * Neuron system. No live chain/money/sends. TEST keys. */
import { DOMAINS, generateTestKey, signed } from "./keys.ts";
import { compilePolicy, compilePolicyUpdate, type PolicyDoc } from "./policy.ts";
import { mintCapability, type CapabilityDoc } from "./capability.ts";
import { ApprovalGate, approvalTokenFor, buildCertificate, presenterProofFor, type Proposal } from "./gate.ts";
import { signEvidence } from "./evidence.ts";
import { buildBatch, checkReceiptProof, makeHeadPin, nextChain, proveReceipt } from "./neuron.ts";
import { verifyApprovalLog } from "./verify.ts";
import { errorText, hashJson } from "./canonical.ts";

const now = Date.now();
const issuer = generateTestKey("TEST issuer");
const approver = generateTestKey("TEST approver");
const agentKey = generateTestKey("TEST agent");
const subKey = generateTestKey("TEST sub-agent");
const checker = generateTestKey("TEST checker");
const evidenceIssuer = generateTestKey("TEST evidence issuer");
const PAYEE = "SyntheticPayee1111111111111111111111111111";
const agentId = hashJson("synthetic-agent");
const subId = hashJson("synthetic-sub-agent");

const policyDoc: PolicyDoc = {
  v: 3, issuer: issuer.name, version: 1, issuedAt: now, expiresAt: now + 7 * 24 * 3600_000,
  approvers: [{ name: "Lauren", publicKeyHex: approver.publicKeyHex }],
  agents: [{ agentId, publicKeyHex: agentKey.publicKeyHex }, { agentId: subId, publicKeyHex: subKey.publicKeyHex }],
  evidenceIssuers: [{ name: "TEST evidence issuer", publicKeyHex: evidenceIssuer.publicKeyHex, kinds: ["model", "tool", "payment", "data"] }],
  checkerPublicKeyHex: checker.publicKeyHex,
  rules: [
    { action: "read", effects: ["read"], autoTierCeiling: 0 },
    { action: "pay_tool", effects: ["money"], autoTierCeiling: 1, maxAmount: "5000000",
      askFirstAbove: "1000000", allowedRecipients: [PAYEE], allowedTools: ["paid_api"],
      allowedMints: ["SyntheticMint"], periodLimit: "10000000", periodSeconds: 86400 },
    { action: "send_message", effects: ["external_send", "irreversible_person"], autoTierCeiling: 0 },
  ],
  toolRegistry: [
    { tool: "search", action: "read", effects: ["read"], allowedArgs: ["q"] },
    { tool: "paid_api", action: "pay_tool", effects: ["money"], allowedArgs: ["endpoint", "amount", "recipient"],
      amountArg: "amount", recipientArg: "recipient" },
    { tool: "messenger", action: "send_message", effects: ["external_send", "irreversible_person"], allowedArgs: ["to", "text"] },
  ],
  forbids: [{ id: "no-huge-pay", action: "pay_tool", minAmount: "4000000", reason: "demo forbid at/above 4.00" }],
  revokedCapabilityIds: [], revokedNonces: [], maxDelegationDepth: 3, approvalMaxAgeMs: 600_000,
  evidence: { tier2MaxAgeMs: 300_000, tier3MaxAgeMs: 120_000, requiredTier2: [], requiredTier3: ["memory"] },
  mints: [{ mint: "SyntheticMint", label: "Synthetic Mint (demo)", decimals: 6 }],
};
const trusted = new Map([[issuer.name, issuer.publicKeyHex]]);
const policy = compilePolicy(signed(issuer, DOMAINS.policy, policyDoc), trusted);
console.log(`policy compiled, hash ${policy.policyHash.slice(0, 16)}... warnings: ${policy.warnings.join("; ") || "none"}`);

const rootCap: CapabilityDoc = {
  v: 3, id: "cap-root", policyHash: policy.policyHash, holder: agentId,
  holderPublicKeyHex: agentKey.publicKeyHex, actions: ["read", "pay_tool", "send_message"],
  tools: ["search", "paid_api", "messenger"], effects: ["read", "money", "external_send", "irreversible_person"],
  maxAmount: "1000000", recipients: [PAYEE], mints: ["SyntheticMint"],
  notBefore: now, expiresAt: now + 3600_000, tierCeiling: 1, delegationDepthRemaining: 2,
};
const childCap: CapabilityDoc = {
  v: 3, id: "cap-child", parentId: "cap-root", policyHash: policy.policyHash, holder: subId,
  holderPublicKeyHex: subKey.publicKeyHex, actions: ["read", "pay_tool"], tools: ["search", "paid_api"],
  effects: ["read", "money"], maxAmount: "250000", recipients: [PAYEE], mints: ["SyntheticMint"],
  notBefore: now, expiresAt: now + 1800_000, tierCeiling: 1, delegationDepthRemaining: 1,
};
const rootChain = [mintCapability(issuer, rootCap, { policy })];
const chain = [...rootChain, mintCapability(agentKey, childCap, { parent: rootCap, policy })];
console.log("capability attenuated 1.00 -> 0.25, holder-bound to sub-agent session key");
try {
  mintCapability(agentKey, { ...childCap, id: "cap-wide", maxAmount: "2000000" }, { parent: rootCap, policy });
  console.log("ERROR: widening mint was not refused");
} catch (e) { console.log(`widening mint refused: ${errorText(e)}`); }

const gate = new ApprovalGate(policy, { checkerKey: checker });
let call = 0;
const show = (label: string, r: ReturnType<ApprovalGate["evaluate"]>) =>
  console.log(`${label.padEnd(42)} -> ${r.verdict.toUpperCase()} tier=${r.tier} ${r.reasonCode}: ${r.reason}`);
const proof = (p: Proposal, key = subKey, ch = chain) => presenterProofFor(key,
  { proposal: p, capabilityChain: ch, policy, nonce: `proof-${p.callId}`, issuedAt: now, expiresAt: now + 300_000 });
const present = (p: Proposal, tier: 2 | 3, nonce: string, evidence: ReturnType<typeof signEvidence>[] = []) => ({
  capabilityChain: chain, evidence, presenterProof: proof(p),
  certificate: buildCertificate({ proposal: p, policy, capabilityChain: chain, evidence,
    allowanceHash: gate.allowanceHashFor(p.action), tier, nonce: `cert-${nonce}`, expiresAt: now + 300_000 }),
  approvalToken: approvalTokenFor(approver, { approver: "Lauren", proposal: p, policy,
    capabilityChain: chain, evidence, tier, nonce, issuedAt: now, expiresAt: now + 300_000 }),
});
const base = () => ({ agentId: subId, callId: `call-${++call}` });

const readP: Proposal = { ...base(), tool: "search", action: "read", effect: "read", args: { q: "neuron" } };
show("tier0 read (capability + presenter proof)", gate.evaluate(readP, { capabilityChain: chain, presenterProof: proof(readP) }));
const payP: Proposal = { ...base(), tool: "paid_api", action: "pay_tool", effect: "money",
  args: { endpoint: "/v1/data" }, amount: "200000", mint: "SyntheticMint", recipient: PAYEE };
show("tier1 pay 0.20 inside child capability", gate.evaluate(payP, { capabilityChain: chain, presenterProof: proof(payP) }));
const truncP: Proposal = { ...base(), tool: "paid_api", action: "pay_tool", effect: "money",
  args: { endpoint: "/v1/data" }, amount: "900000", mint: "SyntheticMint", recipient: PAYEE };
show("truncation: sub presents root alone", gate.evaluate(truncP,
  { capabilityChain: rootChain, presenterProof: proof(truncP, subKey, rootChain) }));
const bigPay: Proposal = { ...base(), tool: "paid_api", action: "pay_tool", effect: "money",
  args: { endpoint: "/v1/data" }, amount: "2000000", mint: "SyntheticMint", recipient: PAYEE };
show("pay 2.00 above ask-first, no cert/token", gate.evaluate(bigPay, { capabilityChain: chain, presenterProof: proof(bigPay) }));
show("pay 2.00 with certificate + named approval", gate.evaluate(bigPay, present(bigPay, 2, "demo-nonce-1")));
show("replay same approval (fresh cert+proof)", gate.evaluate(bigPay, present(bigPay, 2, "demo-nonce-1")));
const hugePay: Proposal = { ...bigPay, callId: `call-${++call}`, amount: "4500000" };
show("pay 4.50 forbidden despite approval", gate.evaluate(hugePay, present(hugePay, 2, "demo-nonce-3")));
const unknownP: Proposal = { ...base(), tool: "shell", action: "exec_shell", effect: "write_reversible", args: { cmd: "ls" } };
show("unknown tool", gate.evaluate(unknownP, { capabilityChain: chain, presenterProof: proof(unknownP) }));
const personAction: Proposal = { ...base(), tool: "messenger", action: "send_message",
  effect: "irreversible_person", args: { to: "synthetic-person", text: "final notice" },
  recipient: "synthetic-person", irreversibleOnPerson: true };
const memory = [signEvidence(approver, "Lauren", { kind: "memory", hash: hashJson("synthetic-memory"),
  source: "synthetic", issuedAt: now, expiresAt: now + 600_000, approvedBy: "Lauren" })];
show("tier3 irreversible on person, no approval", gate.evaluate(personAction,
  { capabilityChain: chain, evidence: memory, presenterProof: proof(personAction) }));
show("tier3 with bound named approval + signed evidence", gate.evaluate(personAction, present(personAction, 3, "demo-nonce-4", memory)));

try {
  compilePolicyUpdate(policy, signed(issuer, DOMAINS.policy, { ...policyDoc, version: 2,
    supersedesHash: policy.policyHash,
    rules: policyDoc.rules.map((r) => r.action === "pay_tool" ? { ...r, maxAmount: "9000000" } : r) }), trusted);
  console.log("ERROR: silent policy widening was not refused");
} catch (e) { console.log(`silent policy widening refused: ${errorText(e).slice(0, 110)}...`); }

try {
  compilePolicyUpdate(policy, signed(issuer, DOMAINS.policy, { ...policyDoc, version: 2,
    supersedesHash: policy.policyHash,
    rules: policyDoc.rules.map((r) => r.action === "send_message" ? { ...r, effects: ["external_send" as const] } : r),
    toolRegistry: policyDoc.toolRegistry.map((t) => t.tool === "messenger" ? { ...t, effects: ["external_send" as const] } : t) }), trusted);
  console.log("ERROR: effect-removal downgrade was not refused");
} catch (e) { console.log(`effect-removal downgrade refused (K1): ${errorText(e).slice(0, 110)}...`); }

const batch = buildBatch(gate.receipts);
const pin = makeHeadPin(gate.receipts);
const pins = { pin, pinnedCheckerPublicKeyHex: checker.publicKeyHex, pinnedPolicyHash: policy.policyHash };
const logCheck = verifyApprovalLog(gate.receipts, policy, pins);
const truncCheck = verifyApprovalLog(gate.receipts.slice(0, -1), policy, pins);
const noPinCheck = verifyApprovalLog(gate.receipts, policy);
console.log(`\nreceipts: ${gate.receipts.length} verdicts: ${JSON.stringify(logCheck.counts)} merkle proof 1: ${checkReceiptProof(proveReceipt(batch, 0, 1))} chain: ${nextChain(Buffer.alloc(32), 0, batch).toString("hex").slice(0, 16)}...`);
console.log(`offline log verify vs pins: ok=${logCheck.ok} ${logCheck.problems.join("; ")}; truncated: ok=${truncCheck.ok}; no pins: ok=${noPinCheck.ok}`);

console.log("salted hash-only receipts: no plaintext proposal/args/recipient/amount in the log above (metadata/reasons visible; salt disclosed only in an opted-in audit bundle)");
console.log("\nSynthetic only. No live chain, money, sends, or public push. TEST keys discarded.");
