import { test } from "node:test";
import assert from "node:assert/strict";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import { hashJson } from "../src/canonical.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { presenterProofFor, type Proposal } from "../src/gate.ts";
import {
  AUTO_DOMAINS, AutonomousGateway, classifyAutoTier, compileAutonomousEnvelope,
  compileAutonomousPolicyUpdate, debitMilliFor, diffAutonomousEnvelope,
  executorSnapshotHash, signAutonomousEnvelope, signAutonomousWideningAck,
  signDelegation, signHaltReset, signRevocation, verifyAnchorPin,
  type AutonomousEnvelopeDoc,
} from "../src/autonomous.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

/** Round 1 autonomous-mode adversarial tests. Synthetic yard only. */

function envelopeDoc(f: ReturnType<typeof fixture>,
  over: Partial<AutonomousEnvelopeDoc> = {}): AutonomousEnvelopeDoc {
  const base: AutonomousEnvelopeDoc = {
    v: 1, issuer: f.issuer.name, agentId: f.agentId, policyHash: f.policy.policyHash,
    epoch: 1, issuedAt: NOW, expiresAt: NOW + 3600_000, autoTierCeiling: 2,
    actions: ["read", "pay_tool", "send_message", "export_data", "write_doc"],
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      perActionDebitCapMilli: 60_000, amountUnitBaseUnits: "100000",
      baseDebitMilli: { tier0: 100, tier1: 1000, tier2: 5000 }, noveltyDebitMilli: 2000 },
    anomaly: { velocityWindowMs: 60_000, velocityMaxAutoActions: 100,
      refusalWindowMs: 60_000, refusalMax: 100, churnWindowMs: 60_000,
      churnMaxNewRecipients: 100, spikeFactor: 5, spikeMinAmount: "2000000" },
    maxClockSkewMs: 3600_000, executionTokenTtlMs: 300_000, maxDelegationDepth: 2,
    askFirstAutoGranted: true, // Round 3: explicit signed ask-first grant
  };
  return { ...base, ...over,
    budget: { ...base.budget, ...(over.budget ?? {}) },
    anomaly: { ...base.anomaly, ...(over.anomaly ?? {}) } };
}
function world(over: Partial<AutonomousEnvelopeDoc> = {},
  policyOverrides: Parameters<typeof fixture>[0] = {}) {
  const clock = { t: EVAL };
  const f = fixture(policyOverrides, { now: () => clock.t });
  const doc = envelopeDoc(f, over);
  const envelope = compileAutonomousEnvelope(signAutonomousEnvelope(f.issuer, doc), f.policy);
  const gateway = new AutonomousGateway(f.gate, envelope,
    { now: () => clock.t, checkerKey: f.checker });
  // Tier-2-granting capability: ceiling 2, wide amount, no recipient bound.
  const cap2Doc: CapabilityDoc = { ...f.capDoc, id: "cap2", maxAmount: "5000000",
    recipients: undefined, tierCeiling: 2, delegationDepthRemaining: 2 };
  delete (cap2Doc as Record<string, unknown>).recipients;
  const chain2 = [mintCapability(f.issuer, cap2Doc, { policy: f.policy })];
  let seq = 0;
  const exporter = (recipient: string): Proposal => ({
    agentId: f.agentId, callId: `exp-${++seq}`, tool: "exporter", action: "export_data",
    effect: "data_release", args: { dataset: "synthetic" }, recipient });
  const messenger = (): Proposal => ({
    agentId: f.agentId, callId: `msg-${++seq}`, tool: "messenger", action: "send_message",
    effect: "irreversible_person", args: { to: "person-x", text: "final" },
    recipient: "person-x", irreversibleOnPerson: true });
  return { f, clock, doc, envelope, gateway, chain2, cap2Doc, exporter, messenger };
}
const revokeDoc = (w: ReturnType<typeof world>, kind: "envelope" | "agent" | "capability",
  targetId: string, nonce: string) => ({
  v: 1 as const, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
  envelopeHash: w.gateway.envelope.envelopeHash, epoch: w.gateway.envelope.doc.epoch,
  targetKind: kind, targetId, nonce, issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000,
});

test("envelope compile: ceiling >=3 rejected, tampered/wrong-policy/wrong-signer refused", () => {
  const w = world();
  const ceil3 = { ...w.doc, autoTierCeiling: 3 } as unknown as AutonomousEnvelopeDoc;
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, ceil3), w.f.policy),
    /at most Tier 2.*Article Zero/);
  const signedEnv = signAutonomousEnvelope(w.f.issuer, w.doc);
  const tampered = { ...signedEnv, doc: { ...signedEnv.doc,
    budget: { ...signedEnv.doc.budget, capacityMilli: 999_000_000 } } };
  assert.throws(() => compileAutonomousEnvelope(tampered, w.f.policy), /does not verify/);
  const wrongPolicy = { ...w.doc, policyHash: hashJson("other-policy") };
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, wrongPolicy), w.f.policy),
    /different policy hash/);
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.agent, w.doc), w.f.policy),
    /does not verify|signer/);
  const outlives = { ...w.doc, expiresAt: NOW + 90_000_000 };
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, outlives), w.f.policy),
    /outlives/);
  assert.ok(w.envelope.warnings.some((x) => x.includes("send_message")));
});

test("classifier: deterministic tier table, unknown halts, tier3 fenced", () => {
  const w = world();
  const c = (p: Proposal) => classifyAutoTier(w.f.policy, p);
  assert.equal(c(w.f.read()).tier, 0);
  assert.equal(c(w.f.pay("500000")).tier, 1);
  assert.equal(c(w.f.pay("1500000")).tier, 2);
  assert.equal(classifyAutoTier(w.f.policy, w.f.pay("600000"), { recipientNovel: true }).tier, 2);
  assert.equal(classifyAutoTier(w.f.policy, w.f.pay("600000"), { recipientNovel: false }).tier, 1);
  assert.equal(classifyAutoTier(w.f.policy, w.f.pay("500000"), { recipientNovel: true }).tier, 1);
  assert.equal(c(w.exporter("R1")).tier, 2);
  assert.equal(c(w.messenger()).tier, 3);
  const unknown = c(w.f.pay("100", { tool: "shell" }));
  assert.equal(unknown.tier, 4); assert.equal(unknown.unknown, true);
  assert.equal(c(w.f.pay("100", { effect: "unknown" })).unknown, true);
  assert.equal(c(w.f.pay("100", { effect: "data_release" })).unknown, true);
  // debit math: base + ceil(amount/unit) points + novelty
  assert.equal(debitMilliFor(w.doc.budget, 1, 500_000n, true), 1000 + 5000 + 2000);
  assert.equal(debitMilliFor(w.doc.budget, 2, 150_001n, false), 5000 + 2000);
  assert.equal(debitMilliFor(w.doc.budget, 0, undefined, false), 100);
});

test("tier1 auto: zero human inside budget, exact debit, executes snapshot", () => {
  const w = world();
  const p1 = w.f.pay("500000");
  const r1 = w.gateway.call(p1, { capabilityChain: w.f.chain });
  assert.equal(r1.result.verdict, "allow"); assert.equal(r1.result.auto, true);
  assert.equal(r1.result.debitMilli, 8000); // 1000 base + 5000 amount + 2000 novel
  assert.equal(r1.execution?.ok, true);
  const r2 = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(r2.result.debitMilli, 6000); // recipient known now
  assert.equal(w.gateway.budgetState().availableMilli, 100_000 - 14_000);
  assert.equal(w.gateway.executions().length, 2);
  assert.equal(w.gateway.executions()[0].snapshotHash, executorSnapshotHash(p1));
});

test("tier2 auto under signed ceiling 2; combined period cap stops splitting", () => {
  const w = world();
  const r1 = w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 });
  assert.equal(r1.result.verdict, "allow", r1.result.reason);
  assert.equal(r1.result.reasonCode, "allow_auto_tier2");
  assert.equal(r1.result.debitMilli, 5000 + 20_000 + 2000);
  assert.equal(r1.execution?.ok, true);
  // Gate escalated (missing human token); engine allowed. Both receipts exist.
  assert.equal(r1.result.gateResult?.verdict, "escalate");
  // Second 2.00 would split past the 3.00 period cap: engine combined
  // accounting (gate spend + tier2 auto spend) escalates, never allows.
  const r2 = w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 });
  assert.equal(r2.result.verdict, "escalate");
  assert.equal(r2.result.reasonCode, "tier2_auto_not_covered");
  assert.match(r2.result.reason, /period limit/);
  assert.equal(w.gateway.executions().length, 1);
  // Replay of the exact first call refuses (burned callId).
  const p = w.f.pay("1000000");
  assert.equal(w.gateway.call(p, { capabilityChain: w.chain2 }).result.verdict, "allow");
  const replay = w.gateway.call(p, { capabilityChain: w.chain2 });
  assert.notEqual(replay.result.verdict, "allow");
});

test("tier2 fences: ceiling 1 envelope, capability ceiling 1, presented invalid token", () => {
  const ceil1 = world({ autoTierCeiling: 1 });
  const gateReceiptsBefore = ceil1.f.gate.receipts.length;
  const r = ceil1.gateway.call(ceil1.f.pay("2000000"), { capabilityChain: ceil1.chain2 });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.reasonCode, "above_auto_ceiling");
  assert.equal(ceil1.f.gate.receipts.length, gateReceiptsBefore); // pre-check, gate untouched
  assert.equal(ceil1.gateway.executions().length, 0);

  const w = world();
  // exporter is tier2; fixture capability ceiling is 1: attenuation stands.
  const r2 = w.gateway.call(w.exporter("PayeeA"), { capabilityChain: w.f.chain });
  assert.equal(r2.result.verdict, "escalate");
  assert.match(r2.result.reason, /tierCeiling 1/);
  const r3 = w.gateway.call(w.exporter("PayeeA"), { capabilityChain: w.chain2 });
  assert.equal(r3.result.verdict, "allow");
  // A presented-but-invalid human token is never ignored for auto.
  const p = w.f.pay("2000000");
  const badToken = w.f.tokenFor(w.f.pay("100"), 2);
  const r4 = w.gateway.call(p, { capabilityChain: w.chain2,
    certificate: w.f.certificateFor(p, 2), approvalToken: badToken });
  assert.notEqual(r4.result.verdict, "allow");
  assert.equal(r4.result.auto, false);
});

test("tier3 never auto at any budget; named-human path still executes", () => {
  const w = world({ budget: { capacityMilli: 10_000_000, perActionDebitCapMilli: 10_000_000 } as never });
  const r = w.gateway.call(w.messenger(), { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.tier, 3);
  assert.equal(r.result.reasonCode, "tier3_named_human");
  assert.deepEqual(r.result.escalation?.approvers, ["ApproverA"]);
  assert.equal(w.gateway.executions().length, 0);
  assert.equal(w.f.gate.receipts.length, 0); // auto path never reached gate
  // Human path: memory evidence + cert + named token through the gateway.
  const p = w.messenger();
  const ev = [w.f.memoryEvidence()];
  const human = w.gateway.call(p, w.f.present(p, 3, { evidence: ev }));
  assert.equal(human.result.verdict, "allow", human.result.reason);
  assert.equal(human.result.auto, false);
  assert.equal(human.result.debitMilli, 0);
  assert.equal(human.execution?.ok, true);
  // Tier3 without evidence escalates even on human path.
  const p2 = w.messenger();
  const noEv = w.gateway.call(p2, w.f.present(p2, 3));
  assert.equal(noEv.result.verdict, "escalate");
  assert.equal(noEv.result.reasonCode, "evidence_required");
});

test("unknown tool/effect halts, never auto, receipted", () => {
  const w = world();
  const r = w.gateway.call(w.f.pay("100", { tool: "shell" }), { capabilityChain: w.f.chain });
  assert.equal(r.result.verdict, "halt_unknown");
  assert.equal(r.result.reasonCode, "unknown_effect_or_tool");
  assert.equal(w.gateway.executions().length, 0);
  assert.ok(w.gateway.receipts.some((x) => x.reasonCode === "unknown_effect_or_tool"));
});

test("budget exhaustion escalates; decay refills exactly; per-action cap escalates", () => {
  const w = world({ budget: { capacityMilli: 9000, perActionDebitCapMilli: 9000 } as never });
  assert.equal(w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.verdict, "allow");
  assert.equal(w.gateway.budgetState().availableMilli, 1000);
  const r = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.reasonCode, "budget_exhausted");
  w.clock.t += 5000; // 5s * 1pt/s = 5000 milli refill, capped at 9000
  assert.equal(w.gateway.budgetState().availableMilli, 6000);
  const r2 = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(r2.result.verdict, "allow"); // debit 6000 exactly
  assert.equal(w.gateway.budgetState().availableMilli, 0);

  const cap = world({ budget: { perActionDebitCapMilli: 10_000 } as never });
  const big = cap.gateway.call(cap.f.pay("2000000"), { capabilityChain: cap.chain2 });
  assert.equal(big.result.verdict, "escalate");
  assert.equal(big.result.reasonCode, "debit_above_per_action_cap");
  assert.equal(cap.gateway.executions().length, 0);
});

test("clock rollback never refills and never resurrects an expired envelope", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // debit 8000
  w.clock.t += 10_000;
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }); // refill +10000 capped, debit 100
  const afterRefill = w.gateway.budgetState().availableMilli;
  assert.equal(afterRefill, 100_000 - 100);
  w.clock.t -= 3_600_000; // rollback an hour
  assert.equal(w.gateway.budgetState().availableMilli, afterRefill);
  const r = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(r.result.verdict, "allow"); // monotonic time, still governed
  assert.equal(w.gateway.budgetState().availableMilli, afterRefill - 6000); // no refill on rollback

  const exp = world();
  exp.clock.t = NOW + 3600_001; // past envelope expiry
  assert.equal(exp.gateway.call(exp.f.read(), { capabilityChain: exp.f.chain }).result.reasonCode,
    "envelope_expired");
  exp.clock.t = EVAL; // rollback cannot resurrect
  assert.equal(exp.gateway.call(exp.f.read(), { capabilityChain: exp.f.chain }).result.reasonCode,
    "envelope_expired");
  assert.equal(exp.gateway.executions().length, 0);
});

test("anomaly velocity halt: signed reset only, wrong signer/haltId refused, budget kept", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 3 } as never });
  for (let i = 0; i < 3; i++)
    assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict, "allow");
  const halted = w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
  assert.equal(halted.result.verdict, "halt_unknown");
  assert.equal(halted.result.reasonCode, "anomaly_halt");
  assert.equal(w.gateway.halted, true);
  assert.ok(w.gateway.receipts.some((x) => x.kind === "halt"));
  const availAtHalt = w.gateway.budgetState().availableMilli;
  const resetDoc = (haltId: string, nonce: string) => ({
    v: 1 as const, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
    envelopeHash: w.gateway.envelope.envelopeHash, haltId, nonce,
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 });
  // agent key cannot reset
  assert.equal(w.gateway.resetHalt(signHaltReset(w.f.agent, resetDoc(w.gateway.haltId!, "r1"))).ok, false);
  // stale/wrong haltId cannot reset
  assert.equal(w.gateway.resetHalt(signHaltReset(w.f.issuer, resetDoc(hashJson("nope"), "r2"))).ok, false);
  assert.equal(w.gateway.halted, true);
  // named approver reset works, receipted, budget NOT restored
  const ok = w.gateway.resetHalt(signHaltReset(w.f.approver, resetDoc(w.gateway.haltId!, "r3"), "ApproverA"));
  assert.equal(ok.ok, true, ok.reason);
  assert.equal(w.gateway.halted, false);
  assert.equal(w.gateway.budgetState().availableMilli, availAtHalt);
  assert.ok(w.gateway.receipts.some((x) => x.kind === "halt_reset"));
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict, "allow");
});

test("anomaly: refusal burst, recipient churn, amount spike each halt fail-closed", () => {
  const refusals = world({ anomaly: { refusalMax: 3 } as never });
  for (let i = 0; i < 3; i++)
    refusals.gateway.call(refusals.f.pay("100", { tool: "shell" }), { capabilityChain: refusals.f.chain });
  assert.equal(refusals.gateway.halted, true);
  assert.equal(refusals.gateway.call(refusals.f.read(), { capabilityChain: refusals.f.chain })
    .result.reasonCode, "anomaly_halt");

  const churn = world({ anomaly: { churnMaxNewRecipients: 2 } as never });
  assert.equal(churn.gateway.call(churn.exporter("R1"), { capabilityChain: churn.chain2 }).result.verdict, "allow");
  assert.equal(churn.gateway.call(churn.exporter("R2"), { capabilityChain: churn.chain2 }).result.verdict, "allow");
  const third = churn.gateway.call(churn.exporter("R3"), { capabilityChain: churn.chain2 });
  assert.equal(third.result.verdict, "halt_unknown");
  assert.match(churn.gateway.haltReason!, /churn/);
  assert.equal(churn.gateway.executions().length, 2);

  const spike = world({ anomaly: { spikeFactor: 3, spikeMinAmount: "100000" } as never });
  for (let i = 0; i < 3; i++)
    assert.equal(spike.gateway.call(spike.f.pay("100000"), { capabilityChain: spike.f.chain }).result.verdict, "allow");
  const spiked = spike.gateway.call(spike.f.pay("400000"), { capabilityChain: spike.f.chain });
  assert.equal(spiked.result.verdict, "halt_unknown");
  assert.match(spike.gateway.haltReason!, /spike/);
  assert.equal(spike.gateway.executions().length, 3);
});

test("simulation dry-run: projected verdicts, zero mutation of engine/gate/executor", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const hashBefore = w.gateway.stateHash();
  const engineReceipts = w.gateway.receipts.length;
  const gateReceipts = w.f.gate.receipts.length;
  const simProposal = w.f.pay("500000");
  const sim = w.gateway.simulate([
    { proposal: simProposal },
    { proposal: w.f.pay("2000000") },
    { proposal: w.messenger() },
    { proposal: w.f.pay("100", { tool: "shell" }) },
    { proposal: w.f.read(), at: w.clock.t + 60_000 },
  ]);
  assert.equal(sim.gateNotSimulated, true);
  assert.deepEqual(sim.results.map((r) => r.verdict),
    ["allow", "allow", "escalate", "halt_unknown", "allow"]);
  assert.equal(sim.results[2].reasonCode, "tier3_named_human");
  assert.ok(sim.projectedAvailableMilli < w.gateway.budgetState().availableMilli + 60_000);
  assert.equal(sim.stateHashBefore, hashBefore);
  assert.equal(sim.stateHashAfter, hashBefore);
  assert.equal(w.gateway.stateHash(), hashBefore);
  assert.equal(w.gateway.receipts.length, engineReceipts);
  assert.equal(w.f.gate.receipts.length, gateReceipts);
  assert.equal(w.gateway.executions().length, 1);
  // Simulated callId was not burned: the real call still allows.
  assert.equal(w.gateway.call(simProposal, { capabilityChain: w.f.chain }).result.verdict, "allow");
});

test("policy/envelope diff: narrowing auto-accepted, widening needs bound signed ack", () => {
  const w = world();
  // Narrowing install, no ack.
  const narrowDoc = envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 1,
    budget: { capacityMilli: 50_000, perActionDebitCapMilli: 50_000 } as never });
  const narrow = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, narrowDoc), w.f.policy);
  assert.equal(w.gateway.installEnvelope(narrow).ok, true);
  assert.equal(w.gateway.budgetState().availableMilli, 50_000); // clamped, not minted
  // Widening install without ack refused.
  const wideDoc = envelopeDoc(w.f, { epoch: 3, autoTierCeiling: 2,
    budget: { capacityMilli: 500_000, perActionDebitCapMilli: 60_000 } as never });
  const wide = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, wideDoc), w.f.policy);
  const diff = diffAutonomousEnvelope(narrow.doc, wide.doc);
  assert.ok(diff.widening.length >= 2);
  assert.equal(w.gateway.installEnvelope(wide).ok, false);
  // Ack bound to wrong widening list refused.
  const badAck = signAutonomousWideningAck(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, oldPolicyHash: w.f.policy.policyHash,
    newPolicyHash: w.f.policy.policyHash, oldEnvelopeHash: narrow.envelopeHash,
    newEnvelopeHash: wide.envelopeHash, wideningHash: hashJson(["something else"]),
    issuedAt: w.clock.t });
  assert.equal(w.gateway.installEnvelope(wide, badAck).ok, false);
  const ack = signAutonomousWideningAck(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, oldPolicyHash: w.f.policy.policyHash,
    newPolicyHash: w.f.policy.policyHash, oldEnvelopeHash: narrow.envelopeHash,
    newEnvelopeHash: wide.envelopeHash, wideningHash: hashJson([...diff.widening].sort()),
    issuedAt: w.clock.t });
  assert.equal(w.gateway.installEnvelope(wide, ack).ok, true);
  // Epoch rollback refused.
  assert.equal(w.gateway.installEnvelope(narrow).ok, false);
});

test("compileAutonomousPolicyUpdate wraps diffPolicy + envelope widening ack", () => {
  const w = world();
  const nextDoc = { ...w.f.doc, version: 2, supersedesHash: w.f.policy.policyHash,
    issuedAt: NOW + 1000 };
  const signedNext = signed(w.f.issuer, DOMAINS.policy, nextDoc);
  // Need next policy hash to bind envelope: compile via update with narrowing envelope first pass
  // is impossible without hash, so compute hash directly (hashJson of doc).
  const nextPolicyHash = hashJson(nextDoc);
  const narrowEnvDoc = { ...envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 1 }),
    policyHash: nextPolicyHash, issuedAt: NOW + 1000 };
  const ok = compileAutonomousPolicyUpdate({
    previousPolicy: w.f.policy, signedNextPolicy: signedNext, trustedIssuers: w.f.trusted,
    previousEnvelope: w.envelope,
    signedNextEnvelope: signAutonomousEnvelope(w.f.issuer, narrowEnvDoc) });
  assert.equal(ok.policy.doc.version, 2);
  assert.equal(ok.envelopeDiff.widening.length, 0);
  const wideEnvDoc = { ...envelopeDoc(w.f, { epoch: 2,
    budget: { capacityMilli: 900_000, perActionDebitCapMilli: 60_000 } as never }),
    policyHash: nextPolicyHash, issuedAt: NOW + 1000 };
  assert.throws(() => compileAutonomousPolicyUpdate({
    previousPolicy: w.f.policy, signedNextPolicy: signedNext, trustedIssuers: w.f.trusted,
    previousEnvelope: w.envelope,
    signedNextEnvelope: signAutonomousEnvelope(w.f.issuer, wideEnvDoc) }),
    /widens authority without signed acknowledgement/);
});

test("revocation mid-stream: envelope, agent (pre-revocation approval), capability; epoch un-revoke", () => {
  const w = world();
  assert.equal(w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.verdict, "allow");
  // wrong signer refused
  assert.equal(w.gateway.revoke(signRevocation(w.f.approver,
    revokeDoc(w, "envelope", w.gateway.envelope.envelopeHash, "x1"))).ok, false);
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "envelope", w.gateway.envelope.envelopeHash, "x2"))).ok, true);
  assert.ok(w.gateway.receipts.some((x) => x.kind === "revocation"));
  const after = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(after.result.verdict, "refuse");
  assert.equal(after.result.reasonCode, "envelope_revoked");
  // revocation nonce replay refused
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "envelope", w.gateway.envelope.envelopeHash, "x2"))).ok, false);
  // Human path still governed by gate alone after envelope revocation.
  const p = w.messenger();
  const human = w.gateway.call(p, w.f.present(p, 3, { evidence: [w.f.memoryEvidence()] }));
  assert.equal(human.result.verdict, "allow");
  // Build a human approval BEFORE agent revocation, present after: refused.
  const p2 = w.f.pay("1500000");
  const presented = w.f.present(p2, 2);
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "agent", w.f.agentId, "x3"))).ok, true);
  const replayed = w.gateway.call(p2, presented);
  assert.equal(replayed.result.verdict, "refuse");
  assert.equal(replayed.result.reasonCode, "agent_revoked");
  // Un-revoke only via new signed envelope with higher epoch.
  const epoch2 = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2 })), w.f.policy);
  assert.equal(w.gateway.installEnvelope(epoch2).ok, true);
  assert.equal(w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.verdict, "allow");

  const cap = world();
  assert.equal(cap.gateway.revoke(signRevocation(cap.f.issuer,
    revokeDoc(cap, "capability", "cap1", "c1"))).ok, true);
  const r = cap.gateway.call(cap.f.pay("500000"), { capabilityChain: cap.f.chain });
  assert.equal(r.result.verdict, "refuse");
  assert.equal(r.result.reasonCode, "capability_revoked");
});

test("delegation attenuation + shared-ledger no-double-spend", () => {
  const w = world({ actions: ["read", "pay_tool"] });
  const childCapDoc: CapabilityDoc = {
    v: 3, id: "child-cap", parentId: "cap2", policyHash: w.f.policy.policyHash,
    holder: w.f.subId, holderPublicKeyHex: w.f.sub.publicKeyHex,
    actions: ["read", "pay_tool"], tools: ["search", "paid_api"],
    effects: ["read", "money"], maxAmount: "500000", recipients: ["PayeeA"],
    mints: ["Mint"], notBefore: NOW, expiresAt: NOW + 3600_000,
    tierCeiling: 1, delegationDepthRemaining: 1 };
  const childChain = [w.chain2[0], mintCapability(w.f.agent, childCapDoc,
    { parent: w.cap2Doc, policy: w.f.policy })];
  const delegation = (over: Record<string, unknown> = {}) => signDelegation(w.f.agent, {
    v: 1, parentEnvelopeHash: w.gateway.envelope.envelopeHash,
    parentAgentId: w.f.agentId, childAgentId: w.f.subId,
    policyHash: w.f.policy.policyHash, epoch: 1, actions: ["read", "pay_tool"],
    autoTierCeiling: 1, budgetShareMilli: 30_000,
    issuedAt: NOW, expiresAt: NOW + 1800_000, nonce: `d-${Math.random()}`, ...over } as never);
  // widening attempts refused
  assert.equal(w.gateway.delegate(delegation({ autoTierCeiling: 3 })).ok, false);
  assert.equal(w.gateway.delegate(delegation({ actions: ["read", "export_data"] })).ok, false);
  assert.equal(w.gateway.delegate(delegation({ expiresAt: NOW + 7200_000 })).ok, false);
  assert.equal(w.gateway.delegate(delegation({ budgetShareMilli: 100_001 })).ok, false);
  const del = w.gateway.delegate(delegation());
  assert.equal(del.ok, true, del.reason);
  const child = del.gateway!;
  assert.equal(w.gateway.budgetState().reservedMilli, 30_000);
  // child auto-pays inside its share; debit hits share AND shared ledger
  const childPay: Proposal = { agentId: w.f.subId, callId: "child-1", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "500000", mint: "Mint", recipient: "PayeeA" };
  const proof = presenterProofFor(w.f.sub, { proposal: childPay, capabilityChain: childChain,
    policy: w.f.policy, nonce: "child-proof-1", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  const cr = child.call(childPay, { capabilityChain: childChain, presenterProof: proof });
  assert.equal(cr.result.verdict, "allow", cr.result.reason);
  assert.equal(cr.result.debitMilli, 8000);
  assert.equal(child.budgetState().childShareRemainingMilli, 22_000);
  assert.equal(w.gateway.budgetState().availableMilli, 92_000);
  assert.equal(w.gateway.budgetState().reservedMilli, 22_000);
  // child ceiling 1: tier2 escalates
  const childBig = { ...childPay, callId: "child-2", amount: "2000000" };
  const proof2 = presenterProofFor(w.f.sub, { proposal: childBig, capabilityChain: childChain,
    policy: w.f.policy, nonce: "child-proof-2", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(child.call(childBig, { capabilityChain: childChain, presenterProof: proof2 })
    .result.verdict, "escalate");
  // Revoking the CHILD envelope (same epoch number as parent) must not
  // revoke the parent envelope: revocation is keyed by envelope hash.
  const childRevoke = { v: 1 as const, issuer: w.f.issuer.name,
    policyHash: w.f.policy.policyHash, envelopeHash: child.envelope.envelopeHash,
    epoch: child.envelope.doc.epoch, targetKind: "envelope" as const,
    targetId: child.envelope.envelopeHash, nonce: "child-revoke-1",
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 };
  assert.equal(child.revoke(signRevocation(w.f.issuer, childRevoke)).ok, true);
  const childAfter = child.call({ ...childPay, callId: "child-3" },
    { capabilityChain: childChain, presenterProof: presenterProofFor(w.f.sub,
      { proposal: { ...childPay, callId: "child-3" }, capabilityChain: childChain,
        policy: w.f.policy, nonce: "child-proof-3", issuedAt: EVAL - 1000,
        expiresAt: EVAL + 300_000 }) });
  assert.equal(childAfter.result.reasonCode, "envelope_revoked");
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict, "allow");
  // parent cannot spend the child's reservation
  const parentSpendable = w.gateway.budgetState().availableMilli - w.gateway.budgetState().reservedMilli;
  assert.equal(parentSpendable, 69_900); // 70k unreserved minus parent read debit 100

  // Sum of shares cannot exceed parent remaining; parent starved by reservations.
  const w2 = world();
  const d = (share: number, nonce: string) => signDelegation(w2.f.agent, {
    v: 1, parentEnvelopeHash: w2.gateway.envelope.envelopeHash,
    parentAgentId: w2.f.agentId, childAgentId: w2.f.subId,
    policyHash: w2.f.policy.policyHash, epoch: 1, actions: ["read"],
    autoTierCeiling: 0, budgetShareMilli: share,
    issuedAt: NOW, expiresAt: NOW + 1800_000, nonce });
  assert.equal(w2.gateway.delegate(d(60_000, "s1")).ok, true);
  assert.equal(w2.gateway.delegate(d(50_000, "s2")).ok, false); // 60k+50k > 100k remaining
  assert.equal(w2.gateway.delegate(d(40_000, "s3")).ok, true);
  const starved = w2.gateway.call(w2.f.pay("500000"), { capabilityChain: w2.f.chain });
  assert.equal(starved.result.verdict, "escalate");
  assert.equal(starved.result.reasonCode, "budget_exhausted");
});

test("anchor pin: truncation, fork/tamper, stale pin, wrong checker all detected", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  const receipts = w.gateway.receipts;
  const opts = { checkerPublicKeyHex: w.f.checker.publicKeyHex, now: w.clock.t, maxAgeMs: 60_000 };
  assert.equal(verifyAnchorPin(pin, receipts, opts).ok, true);
  const truncated = verifyAnchorPin(pin, receipts.slice(0, -1), opts);
  assert.equal(truncated.ok, false);
  assert.match(truncated.problems.join(" "), /truncated/);
  const forked = receipts.map((r, i) => i === 0 ? { ...r, debitMilli: 0 } : r);
  assert.equal(verifyAnchorPin(pin, forked, opts).ok, false);
  const stale = verifyAnchorPin(pin, receipts, { ...opts, now: w.clock.t + 61_000 });
  assert.equal(stale.ok, false); assert.equal(stale.stale, true);
  const wrongKey = generateTestKey("TEST wrong checker");
  assert.equal(verifyAnchorPin(pin, receipts,
    { ...opts, checkerPublicKeyHex: wrongKey.publicKeyHex }).ok, false);
  // log grows past pin beyond max lag => stale flagged
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
  const lag = verifyAnchorPin(pin, w.gateway.receipts, { ...opts, maxLagReceipts: 0 });
  assert.equal(lag.stale, true);
});

test("executor snapshot binding: mismatch, forged, replayed, expired, missing token refused", () => {
  const w = world();
  const p = w.f.pay("500000");
  const r = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(r.verdict, "allow");
  const token = r.executionToken!;
  // snapshot mismatch: amount/recipient/args changed after allow
  assert.equal(w.gateway.execute(token, { ...p, amount: "500001" }).ok, false);
  assert.equal(w.gateway.execute(token, { ...p, recipient: "PayeeB" }).ok, false);
  assert.equal(w.gateway.execute(token, { ...p, args: { endpoint: "/evil" } }).ok, false);
  assert.equal(w.gateway.executions().length, 0);
  // exact snapshot executes once
  assert.equal(w.gateway.execute(token, p).ok, true);
  assert.equal(w.gateway.execute(token, p).ok, false); // replay
  assert.equal(w.gateway.executions().length, 1);
  // forged token (agent-signed) and missing token refused
  const forged = signed(w.f.agent, AUTO_DOMAINS.executionToken, token.doc);
  assert.equal(w.gateway.execute(forged, p).ok, false);
  assert.equal(w.gateway.execute(null, p).ok, false);
  assert.equal(w.gateway.execute({}, p).ok, false);
  // expired token refused
  const p2 = w.f.pay("500000");
  const r2 = w.gateway.evaluate(p2, { capabilityChain: w.f.chain });
  w.clock.t += 301_000;
  assert.match(w.gateway.execute(r2.executionToken, p2).reason, /expired/);
  assert.equal(w.gateway.executions().length, 1);
  // revocation between allow and execute refuses
  const w2 = world();
  const p3 = w2.f.pay("500000");
  const r3 = w2.gateway.evaluate(p3, { capabilityChain: w2.f.chain });
  w2.gateway.revoke(signRevocation(w2.f.issuer, revokeDoc(w2, "agent", w2.f.agentId, "e1")));
  assert.match(w2.gateway.execute(r3.executionToken, p3).reason, /revoked/);
  assert.equal(w2.gateway.executions().length, 0);
});

test("complete mediation reference: executor not exposed, gate allow alone executes nothing", () => {
  const w = world();
  assert.equal((w.gateway as unknown as Record<string, unknown>).executor, undefined);
  assert.equal((w.gateway as unknown as Record<string, unknown>).fn, undefined);
  // Even a genuine gate allow does not reach the executor without the
  // gateway execution token. Honest fence: in-process only; a real host
  // needs process isolation so this is the ONLY path (see README).
  const gateOnly = w.f.gate.evaluate(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(gateOnly.verdict, "allow");
  assert.equal(w.gateway.executions().length, 0);
  const viaGateway = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(viaGateway.execution?.ok, true);
  assert.equal(w.gateway.executions().length, 1);
});

test("gate refusals are never overridden by autonomous budget", () => {
  const w = world();
  // forbidden amount (>= 4.00) with tier2 chain and full budget: gate refuse stands
  const r = w.gateway.call(w.f.pay("4500000"), { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "refuse");
  assert.equal(r.result.reasonCode, "forbidden");
  // recipient not on policy allowlist
  const r2 = w.gateway.call(w.f.pay("500000", { recipient: "PayeeB" }), { capabilityChain: w.chain2 });
  assert.equal(r2.result.verdict, "refuse");
  assert.equal(w.gateway.executions().length, 0);
  assert.equal(w.gateway.budgetState().availableMilli, 100_000); // no debit on refusal
});
