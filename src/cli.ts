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
import {
  AutonomousGateway, compileAutonomousEnvelope, signAutonomousEnvelope,
  signHaltReset, type AutonomousEnvelopeDoc,
} from "./autonomous.ts";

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
  approvers: [{ name: "ApproverA", publicKeyHex: approver.publicKeyHex }],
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
  approvalToken: approvalTokenFor(approver, { approver: "ApproverA", proposal: p, policy,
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
const memory = [signEvidence(approver, "ApproverA", { kind: "memory", hash: hashJson("synthetic-memory"),
  source: "synthetic", issuedAt: now, expiresAt: now + 600_000, approvedBy: "ApproverA" })];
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

/* ---- Autonomous mode demo (Round 3): human signs once ---- */
console.log("\n--- autonomous mode (synthetic yard) ---");
{
  // A second gate for the root agent, same signed policy. The human
  // (issuer) signs ONE envelope: ceiling Tier 2, explicit ask-first
  // grant, risk budget, anomaly fences, expiry. After that, actions
  // inside budget run with zero per-action human. Exceptions, exact:
  // Tier 3 named-human, halt reset, expiry renewal, widening ack,
  // revocation/pause, clock recovery (see README). Tier 3 never autos.
  const autoGate = new ApprovalGate(policy, { checkerKey: checker });
  const cap2: CapabilityDoc = { ...rootCap, id: "cap-auto", maxAmount: "5000000",
    tierCeiling: 2, delegationDepthRemaining: 1 };
  delete (cap2 as Record<string, unknown>).recipients;
  const autoChain = [mintCapability(issuer, cap2, { policy })];
  const envelopeDoc: AutonomousEnvelopeDoc = {
    v: 1, issuer: issuer.name, agentId, policyHash: policy.policyHash,
    epoch: 1, issuedAt: now, expiresAt: now + 3600_000, autoTierCeiling: 2,
    actions: ["read", "pay_tool", "send_message"], askFirstAutoGranted: true,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      perActionDebitCapMilli: 60_000, amountUnitBaseUnits: "100000",
      baseDebitMilli: { tier0: 100, tier1: 1000, tier2: 5000 }, noveltyDebitMilli: 2000 },
    anomaly: { velocityWindowMs: 60_000, velocityMaxAutoActions: 4,
      refusalWindowMs: 60_000, refusalMax: 100, churnWindowMs: 60_000,
      churnMaxNewRecipients: 100, spikeFactor: 5, spikeMinAmount: "2000000" },
    maxClockSkewMs: 3600_000, executionTokenTtlMs: 300_000, maxDelegationDepth: 1,
  };
  const envelope = compileAutonomousEnvelope(
    signAutonomousEnvelope(issuer, envelopeDoc), policy);
  const gateway = new AutonomousGateway(autoGate, envelope, { checkerKey: checker });
  console.log("autonomous: human signs once (envelope ceiling Tier 2, budget 100 points, ask-first grant explicit; exceptions: Tier 3/halt reset/renewal/widening ack/revocation/clock recovery)");
  let autoCall = 0;
  const autoPay = (amount: string): Proposal => ({ agentId, callId: `auto-${++autoCall}`,
    tool: "paid_api", action: "pay_tool", effect: "money",
    args: { endpoint: "/v1/data" }, amount, mint: "SyntheticMint", recipient: PAYEE });
  const autoProof = (p: Proposal) => presenterProofFor(agentKey,
    { proposal: p, capabilityChain: autoChain, policy,
      nonce: `auto-proof-${p.callId}`, issuedAt: now, expiresAt: now + 300_000 });
  const presentAuto = (p: Proposal) =>
    ({ capabilityChain: autoChain, presenterProof: autoProof(p) });
  const must = (label: string, cond: boolean) => {
    if (!cond) throw new Error(`demo assertion failed: ${label}`);
  };
  // Dry-run first: projected verdicts, zero state change.
  const dryItems = [autoPay("500000"), autoPay("2000000")].map((p) =>
    ({ proposal: p, presented: presentAuto(p) }));
  const dry = gateway.simulate(dryItems);
  console.log(`dry-run simulate -> ${dry.results.map((r) => `${r.verdict}/${r.reasonCode}`).join(", ")}; projected budget ${dry.projectedAvailableMilli} milli-points; state unchanged: ${dry.stateHashBefore === dry.stateHashAfter}`);
  must("dry-run projects two allows", dry.results.every((r) => r.verdict === "allow"));
  must("dry-run mutates nothing", dry.stateHashBefore === dry.stateHashAfter);
  // Real auto actions inside budget: zero per-action human (exceptions above).
  const p1 = autoPay("500000");
  const r1 = gateway.call(p1, presentAuto(p1));
  console.log(`auto tier1 pay 0.50, no human -> ${r1.result.verdict} debit=${r1.result.debitMilli} executed=${r1.execution?.ok}`);
  must("tier1 auto allow+execute", r1.result.verdict === "allow" && r1.execution?.ok === true);
  const p2 = autoPay("2000000");
  const r2 = gateway.call(p2, presentAuto(p2));
  console.log(`auto tier2 pay 2.00 above ask-first, no human -> ${r2.result.verdict}/${r2.result.reasonCode} debit=${r2.result.debitMilli} executed=${r2.execution?.ok}`);
  must("tier2 auto allow+execute", r2.result.reasonCode === "allow_auto_tier2" && r2.execution?.ok === true);
  // Tier 3: escalates to the named human, never auto at any budget.
  const person: Proposal = { agentId, callId: `auto-${++autoCall}`, tool: "messenger",
    action: "send_message", effect: "irreversible_person",
    args: { to: "synthetic-person", text: "final" },
    recipient: "synthetic-person", irreversibleOnPerson: true };
  const r3 = gateway.call(person, presentAuto(person));
  console.log(`tier3 escalates to named human (${r3.result.escalation?.approvers.join(", ")}) -> ${r3.result.verdict}/${r3.result.reasonCode}, executed=${r3.execution?.ok ?? false}`);
  must("tier3 escalates, never executes", r3.result.verdict === "escalate" && !r3.execution);
  // Anomaly halt: velocity burst (max 4 auto actions/minute here).
  let halted = false;
  for (let i = 0; i < 6 && !halted; i++) {
    const rp: Proposal = { agentId, callId: `auto-${++autoCall}`, tool: "search",
      action: "read", effect: "read", args: { q: "neuron" } };
    const rr = gateway.call(rp, presentAuto(rp));
    if (rr.result.reasonCode === "anomaly_halt") halted = true;
  }
  console.log(`anomaly halt on velocity burst -> halted=${gateway.halted}; budget left ${gateway.budgetState().availableMilli} milli-points`);
  must("velocity burst halts auto mode", halted && gateway.halted);
  // Signed reset by the issuer resumes auto mode; budget is not restored.
  const reset = gateway.resetHalt(signHaltReset(issuer, {
    v: 1, issuer: issuer.name, policyHash: policy.policyHash,
    envelopeHash: envelope.envelopeHash, haltId: gateway.haltId!,
    nonce: "demo-reset-1", issuedAt: now, expiresAt: now + 300_000 }));
  console.log(`signed reset -> ok=${reset.ok}; auto resumes inside remaining budget`);
  must("signed reset clears halt", reset.ok && !gateway.halted);
  console.log("autonomous demo done: sign once, auto inside budget, Tier 3 to named human, anomaly halt + signed reset. Yard prototype; no Neuron affiliation or integration claim.");
}

console.log("\nSynthetic only. No live chain, money, sends, or public push. TEST keys discarded.");
