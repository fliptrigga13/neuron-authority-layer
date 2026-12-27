import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hashJson } from "../src/canonical.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { ApprovalGate, presenterProofFor, type Proposal } from "../src/gate.ts";
import { signEvidence } from "../src/evidence.ts";
import {
  AutonomousGateway, FileAutonomousStore, InMemoryAutonomousStore,
  compileAutonomousEnvelope, signAutonomousEnvelope, signAutonomousWideningAck,
  signClockRecovery, signDelegation, signHaltReset, signRevocation,
  verifyAutonomousReceipts, diffAutonomousEnvelope,
  type AutonomousEnvelopeDoc, type GatewayOptions,
} from "../src/autonomous.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

/** Round 2 hardening adversarial tests. Synthetic yard only, test keys. */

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
  policyOverrides: Parameters<typeof fixture>[0] = {},
  gatewayOpts: Partial<GatewayOptions> = {}) {
  const clock = { t: EVAL };
  const f = fixture(policyOverrides, { now: () => clock.t });
  const doc = envelopeDoc(f, over);
  const envelope = compileAutonomousEnvelope(signAutonomousEnvelope(f.issuer, doc), f.policy);
  const gateway = new AutonomousGateway(f.gate, envelope,
    { now: () => clock.t, checkerKey: f.checker, ...gatewayOpts });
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
  const restart = (opts: Partial<GatewayOptions> = {}) =>
    new AutonomousGateway(f.gate, envelope,
      { now: () => clock.t, checkerKey: f.checker, ...gatewayOpts, ...opts });
  return { f, clock, doc, envelope, gateway, chain2, cap2Doc, exporter, messenger, restart };
}
const revokeDoc = (w: ReturnType<typeof world>, kind: "envelope" | "agent" | "capability",
  targetId: string, nonce: string) => ({
  v: 1 as const, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
  envelopeHash: w.gateway.envelope.envelopeHash, epoch: w.gateway.envelope.doc.epoch,
  targetKind: kind, targetId, nonce, issuedAt: w.clock.t - 1000,
  expiresAt: w.clock.t + 300_000,
});

/* ---------------- 1. Persistence ---------------- */

test("persistence: restart does not refill budget, drop halt, or drop revocation", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ anomaly: { velocityMaxAutoActions: 3 } as never }, {}, { store });
  assert.equal(w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain })
    .result.verdict, "allow"); // debit 8000
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "capability", "cap1", "p1"))).ok, true);
  for (let i = 0; i < 3; i++)
    w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.chain2 })
    .result.reasonCode, "anomaly_halt");
  const counterAtHalt = w.gateway.ledgerCounter;
  // Simulated restart: brand-new gateway object, same store.
  const gw2 = w.restart();
  assert.equal(gw2.budgetState().availableMilli, 100_000 - 8000 - 200); // pay + 2 reads, 3rd read velocity-halts
  assert.equal(gw2.halted, true);
  assert.ok(gw2.ledgerCounter >= counterAtHalt);
  const blocked = gw2.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(blocked.result.reasonCode, "anomaly_halt");
  // Signed reset on the restarted gateway; capability revocation survives.
  const reset = gw2.resetHalt(signHaltReset(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
    envelopeHash: w.envelope.envelopeHash, haltId: gw2.haltId!, nonce: "p-reset",
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 }));
  assert.equal(reset.ok, true, reset.reason);
  const capBlocked = gw2.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(capBlocked.result.reasonCode, "capability_revoked");
  assert.equal(gw2.budgetState().availableMilli, 100_000 - 8200); // reset restored nothing
});

test("persistence: two gateways on one store share one ledger, never double budget", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ budget: { capacityMilli: 15_000, perActionDebitCapMilli: 15_000,
    refillMilliPerSecond: 0 } as never }, {}, { store });
  const gw2 = w.restart();
  const p1 = w.f.pay("500000");
  const r1 = w.gateway.evaluate(p1, { capabilityChain: w.f.chain });
  assert.equal(r1.verdict, "allow"); // debit 8000 of 15000
  assert.equal(gw2.budgetState().availableMilli, 7000); // gw2 sees gw1 debit
  const starved = gw2.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(starved.result.verdict, "allow"); // debit 6000, 1000 left
  const third = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(third.result.reasonCode, "budget_exhausted"); // shared, not doubled
  // Execution token minted by gw1 executes once via gw2, replay via gw1 refused.
  assert.equal(gw2.execute(r1.executionToken, p1).ok, true);
  assert.equal(w.gateway.execute(r1.executionToken, p1).ok, false);
  // Call replay across gateways refused.
  assert.equal(gw2.call(p1, { capabilityChain: w.f.chain }).result.reasonCode, "call_replay");
  // Install via gw1 makes gw2 stale: it refuses rather than operating old.
  const epoch2 = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 1,
      budget: { capacityMilli: 15_000, perActionDebitCapMilli: 15_000,
        refillMilliPerSecond: 0 } as never })), w.f.policy);
  assert.equal(w.gateway.installEnvelope(epoch2).ok, true);
  assert.throws(() => gw2.call(w.f.read(), { capabilityChain: w.f.chain }), /stale/);
});

test("persistence: file store signed state, tamper refused, rollback detected by counter", () => {
  const dir = mkdtempSync(join(tmpdir(), "auto-store-"));
  const path = join(dir, "ledger.json");
  const w = world();
  const fileStore = () => new FileAutonomousStore(path, { stateKey: w.f.checker });
  const gw = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: fileStore() });
  assert.equal(gw.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.verdict, "allow");
  const counterAfterSpend = gw.ledgerCounter;
  const snapshotAfterSpend = readFileSync(path, "utf8");
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict, "allow");
  // Restart from disk: budget carried, not refilled.
  const gw2 = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: fileStore() });
  assert.equal(gw2.budgetState().availableMilli, 100_000 - 8000 - 100);
  // Roll the file back to the post-spend snapshot: gw2 saw a higher
  // counter, so its next operation fails closed.
  writeFileSync(path, snapshotAfterSpend);
  assert.throws(() => gw2.call(w.f.read(), { capabilityChain: w.f.chain }), /rollback/);
  // A fresh gateway with a counter pin also refuses the rolled-back file.
  assert.throws(() => new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: fileStore(),
      storeCounterPin: counterAfterSpend + 1 }), /below the pinned counter/);
  // Tampered state (valid JSON, broken signature) refused at construction.
  const tampered = JSON.parse(snapshotAfterSpend) as
    { partitions: Record<string, { state: { availableMilli: number } }> };
  for (const part of Object.values(tampered.partitions)) part.state.availableMilli = 100_000;
  writeFileSync(path, JSON.stringify(tampered));
  assert.throws(() => new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: fileStore() }),
    /signature does not verify/);
});

test("persistence: successor envelope inherits ledger; widening needs ack; foreign envelope refused", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // debit 8000
  // Same epoch, different envelope: construction refused, no fresh start.
  const foreign = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { autoTierCeiling: 1 })), w.f.policy);
  assert.throws(() => new AutonomousGateway(w.f.gate, foreign,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /different envelope/);
  // Higher epoch narrowing successor inherits budget (no refill).
  const epoch2 = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 1 })), w.f.policy);
  const gw2 = new AutonomousGateway(w.f.gate, epoch2,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(gw2.budgetState().availableMilli, 92_000);
  assert.ok(gw2.receipts.some((r) => r.reasonCode === "successor_inheritance"));
  // Widening successor without ack refused; with bound ack inherits.
  const wide = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 3, autoTierCeiling: 2,
      budget: { capacityMilli: 500_000, perActionDebitCapMilli: 60_000 } as never })),
    w.f.policy);
  assert.throws(() => new AutonomousGateway(w.f.gate, wide,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }),
    /widens authority/);
  const diff = diffAutonomousEnvelope(epoch2.doc, wide.doc);
  const ack = signAutonomousWideningAck(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, oldPolicyHash: w.f.policy.policyHash,
    newPolicyHash: w.f.policy.policyHash, oldEnvelopeHash: epoch2.envelopeHash,
    newEnvelopeHash: wide.envelopeHash, wideningHash: hashJson([...diff.widening].sort()),
    issuedAt: w.clock.t });
  const gw3 = new AutonomousGateway(w.f.gate, wide,
    { now: () => w.clock.t, checkerKey: w.f.checker, store, envelopeWideningAck: ack });
  assert.equal(gw3.budgetState().availableMilli, 92_000); // larger capacity, no top-up
});

/* ---------------- 2. Tier 2 override seam differential ---------------- */

test("seam: malformed presented token/certificate is never ignored (null-token hole)", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 1 } as never });
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }); // velocity halt
  assert.equal(w.gateway.halted, true);
  const avail = w.gateway.budgetState().availableMilli;
  for (const presented of [
    { capabilityChain: w.f.chain, approvalToken: null },
    { capabilityChain: w.f.chain, approvalToken: "yes" },
    { capabilityChain: w.f.chain, certificate: null },
  ]) {
    const r = w.gateway.call(w.f.pay("500000"), presented as never);
    assert.equal(r.result.verdict, "refuse", JSON.stringify(presented));
    assert.match(r.result.reasonCode, /malformed_presented/);
    assert.equal(r.execution, undefined);
  }
  assert.equal(w.gateway.budgetState().availableMilli, avail); // nothing free
  assert.equal(w.gateway.executions().length, 1);
});

test("seam: cert-only / token-only variants never auto-allow", () => {
  const w = world();
  const p = w.f.pay("2000000");
  // Valid cert, no token: gate escalates approval_required; cert presented
  // blocks the override.
  const certOnly = w.gateway.call(p, { capabilityChain: w.chain2,
    certificate: w.f.certificateFor(p, 2, { chain: w.chain2 }) });
  assert.equal(certOnly.result.verdict, "escalate");
  assert.equal(certOnly.result.auto, false);
  // Invalid cert, no token: gate refuses; stands.
  const p2 = w.f.pay("2000000");
  const badCert = { ...w.f.certificateFor(p2, 2, { chain: w.chain2 }), nonce: "x",
    actionHash: hashJson("other") };
  const badCertR = w.gateway.call(p2, { capabilityChain: w.chain2, certificate: badCert });
  assert.equal(badCertR.result.verdict, "refuse");
  // Valid token, no cert: gate escalates certificate_required before token
  // validation; token presented blocks the override.
  const p3 = w.f.pay("2000000");
  const tokenOnly = w.gateway.call(p3, { capabilityChain: w.chain2,
    approvalToken: w.f.tokenFor(p3, 2, { chain: w.chain2 }) });
  assert.equal(tokenOnly.result.verdict, "escalate");
  assert.equal(tokenOnly.result.auto, false);
  // Invalid token, no cert: still escalate, never auto.
  const p4 = w.f.pay("2000000");
  const badToken = w.f.tokenFor(w.f.pay("100"), 2, { chain: w.chain2 });
  const badTokenR = w.gateway.call(p4, { capabilityChain: w.chain2, approvalToken: badToken });
  assert.notEqual(badTokenR.result.verdict, "allow");
  assert.equal(w.gateway.executions().length, 0);
});

test("seam: evidence escalation is never overridden; satisfied evidence + no human auto-allows", () => {
  const w = world({}, { evidence: { tier2MaxAgeMs: 300_000, tier3MaxAgeMs: 120_000,
    requiredTier2: ["model"], requiredTier3: ["memory"] } });
  const noEv = w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 });
  assert.equal(noEv.result.verdict, "escalate");
  assert.equal(noEv.result.reasonCode, "evidence_required");
  assert.equal(noEv.result.auto, false);
  const ev = signEvidence(w.f.evidenceIssuer, "TEST evidence issuer", {
    kind: "model", hash: hashJson("model-run-1"), source: "synthetic",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  const withEv = w.gateway.call(w.f.pay("2000000"),
    { capabilityChain: w.chain2, evidence: [ev] });
  assert.equal(withEv.result.verdict, "allow", withEv.result.reason);
  assert.equal(withEv.result.reasonCode, "allow_auto_tier2");
  // Stale evidence presented: gate refuses, override never sees it.
  const stale = signEvidence(w.f.evidenceIssuer, "TEST evidence issuer", {
    kind: "model", hash: hashJson("model-run-2"), source: "synthetic",
    issuedAt: EVAL - 400_000, expiresAt: EVAL + 300_000 });
  const staleR = w.gateway.call(w.exporter("R1"),
    { capabilityChain: w.chain2, evidence: [stale] });
  assert.equal(staleR.result.verdict, "refuse");
});

test("seam: capability covers edges and ceiling chain widening never auto-allow", () => {
  const w = world();
  const mkCap = (over: Partial<CapabilityDoc>, id: string) => {
    const doc: CapabilityDoc = { ...w.cap2Doc, id, ...over };
    if (over.recipients === undefined && !("recipients" in over))
      delete (doc as Record<string, unknown>).recipients;
    return [mintCapability(w.f.issuer, doc, { policy: w.f.policy })];
  };
  // Recipient bound excludes the export recipient.
  const recipCap = mkCap({ recipients: ["SomeoneElse"] }, "cap-recip");
  assert.equal(w.gateway.call(w.exporter("PayeeA"), { capabilityChain: recipCap })
    .result.verdict, "escalate");
  // Amount bound below the Tier 2 amount.
  const amountCap = mkCap({ maxAmount: "1000000" }, "cap-amount");
  assert.equal(w.gateway.call(w.f.pay("2000000"), { capabilityChain: amountCap })
    .result.verdict, "escalate");
  // Tool bound excludes the exporter tool.
  const toolCap = mkCap({ tools: ["paid_api", "search"] }, "cap-tool");
  assert.equal(w.gateway.call(w.exporter("PayeeA"), { capabilityChain: toolCap })
    .result.verdict, "escalate");
  // Effect bound excludes data_release.
  const effectCap = mkCap({ effects: ["read", "money"] }, "cap-effect");
  assert.equal(w.gateway.call(w.exporter("PayeeA"), { capabilityChain: effectCap })
    .result.verdict, "escalate");
  // Leaf ceiling exactly 2 covering everything: auto-allows (control).
  assert.equal(w.gateway.call(w.exporter("PayeeA"), { capabilityChain: w.chain2 })
    .result.verdict, "allow");
  // Hand-built widening chain: parent ceiling 1, leaf ceiling 2 signed by
  // parent holder. Gate chain verification refuses; no override.
  const parentDoc: CapabilityDoc = { ...w.f.capDoc, id: "cap-parent", tierCeiling: 1,
    maxAmount: "5000000", delegationDepthRemaining: 2 };
  delete (parentDoc as Record<string, unknown>).recipients;
  const parent = mintCapability(w.f.issuer, parentDoc, { policy: w.f.policy });
  const leafDoc: CapabilityDoc = { ...parentDoc, id: "cap-leaf", parentId: "cap-parent",
    tierCeiling: 2, delegationDepthRemaining: 1 };
  assert.throws(() => mintCapability(w.f.agent, leafDoc,
    { parent: parentDoc, policy: w.f.policy }), /widens tier ceiling/);
});

test("seam: global cap and call cap bind Tier 2 auto spend", () => {
  const global = world({}, { globalPeriodLimit: "3000000", globalPeriodSeconds: 86400 });
  assert.equal(global.gateway.call(global.f.pay("2000000"),
    { capabilityChain: global.chain2 }).result.verdict, "allow");
  const second = global.gateway.call(global.f.pay("2000000"),
    { capabilityChain: global.chain2 });
  assert.equal(second.result.verdict, "escalate");
  assert.match(second.result.reason, /period limit/);

  const w0 = world();
  const rules = w0.f.doc.rules.map((r) => r.action === "export_data"
    ? { ...r, maxCallsPerPeriod: 2, periodSeconds: 3600,
        periodLimit: "100000000" } : r);
  const w = world({}, { rules });
  assert.equal(w.gateway.call(w.exporter("R1"), { capabilityChain: w.chain2 }).result.verdict, "allow");
  assert.equal(w.gateway.call(w.exporter("R1"), { capabilityChain: w.chain2 }).result.verdict, "allow");
  const third = w.gateway.call(w.exporter("R1"), { capabilityChain: w.chain2 });
  assert.equal(third.result.verdict, "escalate");
  assert.match(third.result.reason, /call cap/);
  assert.equal(w.gateway.executions().length, 2);
});

test("seam: replay across the override in both directions and presenter-nonce reuse", () => {
  const w = world();
  // Tier 2 auto first, then same callId as Tier 1: refused.
  const p = w.f.pay("2000000");
  assert.equal(w.gateway.call(p, { capabilityChain: w.chain2 }).result.verdict, "allow");
  const replay1 = w.gateway.call({ ...p, amount: "500000" }, { capabilityChain: w.f.chain });
  assert.equal(replay1.result.verdict, "refuse");
  assert.equal(replay1.result.reasonCode, "call_replay");
  // Tier 1 first, then same callId as Tier 2 auto: refused.
  const p2 = w.f.pay("500000");
  assert.equal(w.gateway.call(p2, { capabilityChain: w.f.chain }).result.verdict, "allow");
  const replay2 = w.gateway.call({ ...p2, amount: "1000000" }, { capabilityChain: w.chain2 });
  assert.equal(replay2.result.verdict, "refuse");
  assert.equal(replay2.result.reasonCode, "call_replay");
  // Presenter nonce spent on a Tier 2 auto allow cannot replay on Tier 1.
  const p3 = w.exporter("R9");
  const proof = presenterProofFor(w.f.agent, { proposal: p3, capabilityChain: w.chain2,
    policy: w.f.policy, nonce: "shared-nonce", issuedAt: EVAL - 1000,
    expiresAt: EVAL + 300_000 });
  assert.equal(w.gateway.call(p3, { capabilityChain: w.chain2, presenterProof: proof })
    .result.verdict, "allow");
  const p4 = w.f.pay("100000");
  const proof2 = presenterProofFor(w.f.agent, { proposal: p4, capabilityChain: w.f.chain,
    policy: w.f.policy, nonce: "shared-nonce", issuedAt: EVAL - 1000,
    expiresAt: EVAL + 300_000 });
  const replay3 = w.gateway.call(p4, { capabilityChain: w.f.chain, presenterProof: proof2 });
  assert.equal(replay3.result.verdict, "refuse");
  assert.equal(replay3.result.reasonCode, "presenter_proof_replay");
});

test("seam: combined caps stop Tier2-auto + human and Tier2-auto + Tier1 splitting", () => {
  const w = world();
  assert.equal(w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 })
    .result.verdict, "allow"); // Tier 2 auto 2.00 of 3.00 period cap
  // Human-approved 2.00 more would total 4.00: refused before gate burns token.
  const humanBig = w.f.pay("2000000");
  const refused = w.gateway.call(humanBig, w.f.present(humanBig, 2));
  assert.equal(refused.result.verdict, "refuse");
  assert.equal(refused.result.reasonCode, "over_combined_cap");
  // Human-approved 1.00 fits exactly.
  const humanFit = w.f.pay("1000000");
  assert.equal(w.gateway.call(humanFit, w.f.present(humanFit, 2)).result.verdict, "allow");

  const w2 = world();
  assert.equal(w2.gateway.call(w2.f.pay("2000000"), { capabilityChain: w2.chain2 })
    .result.verdict, "allow");
  assert.equal(w2.gateway.call(w2.f.pay("1000000"), { capabilityChain: w2.chain2 })
    .result.verdict, "allow"); // Tier 1 (at ask-first), total 3.00
  const split = w2.gateway.call(w2.f.pay("500000"), { capabilityChain: w2.f.chain });
  assert.equal(split.result.verdict, "refuse");
  assert.equal(split.result.reasonCode, "over_combined_cap");
});

/* ---------------- 3. Parent/child accounting ---------------- */

function delegationWorld() {
  const w = world({ actions: ["read", "pay_tool"],
    budget: { refillMilliPerSecond: 0 } as never });
  const childCapDoc: CapabilityDoc = {
    v: 3, id: "child-cap", parentId: "cap2", policyHash: w.f.policy.policyHash,
    holder: w.f.subId, holderPublicKeyHex: w.f.sub.publicKeyHex,
    actions: ["read", "pay_tool"], tools: ["search", "paid_api"],
    effects: ["read", "money"], maxAmount: "500000", recipients: ["PayeeA"],
    mints: ["Mint"], notBefore: NOW, expiresAt: NOW + 3600_000,
    tierCeiling: 1, delegationDepthRemaining: 1 };
  const childChain = [w.chain2[0], mintCapability(w.f.agent, childCapDoc,
    { parent: w.cap2Doc, policy: w.f.policy })];
  const grandCapDoc: CapabilityDoc = {
    v: 3, id: "grand-cap", parentId: "child-cap", policyHash: w.f.policy.policyHash,
    holder: w.f.agentId, holderPublicKeyHex: w.f.agent.publicKeyHex,
    actions: ["read", "pay_tool"], tools: ["search", "paid_api"],
    effects: ["read", "money"], maxAmount: "500000", recipients: ["PayeeA"],
    mints: ["Mint"], notBefore: NOW, expiresAt: NOW + 3600_000,
    tierCeiling: 1, delegationDepthRemaining: 0 };
  const grandChain = [...childChain, mintCapability(w.f.sub, grandCapDoc,
    { parent: childCapDoc, policy: w.f.policy })];
  let n = 0;
  const delegateDoc = (parentHash: string, parentAgent: string, childAgent: string,
    share: number, expiresAt = NOW + 1800_000) => ({
    v: 1 as const, parentEnvelopeHash: parentHash, parentAgentId: parentAgent,
    childAgentId: childAgent, policyHash: w.f.policy.policyHash, epoch: 1,
    actions: ["read", "pay_tool"], autoTierCeiling: 1 as const,
    budgetShareMilli: share, issuedAt: NOW, expiresAt, nonce: `del-${++n}` });
  const payAs = (agentId: string, callId: string): Proposal => ({
    agentId, callId, tool: "paid_api", action: "pay_tool", effect: "money",
    args: { endpoint: "/x" }, amount: "500000", mint: "Mint", recipient: "PayeeA" });
  const proofAs = (key: typeof w.f.agent, p: Proposal, chain: typeof childChain,
    nonce: string) => presenterProofFor(key, { proposal: p, capabilityChain: chain,
    policy: w.f.policy, nonce, issuedAt: EVAL - 1000, expiresAt: w.clock.t + 300_000 });
  return { w, childChain, grandChain, delegateDoc, payAs, proofAs };
}

test("delegation depth>1: grandchild share transfers from child share only; expiry refunds child", () => {
  const { w, childChain, grandChain, delegateDoc, payAs, proofAs } = delegationWorld();
  const del = w.gateway.delegate(signDelegation(w.f.agent,
    delegateDoc(w.gateway.envelope.envelopeHash, w.f.agentId, w.f.subId, 30_000)));
  assert.equal(del.ok, true, del.reason);
  const child = del.gateway!;
  // Child cannot allocate root unreserved (70k) beyond its own 30k share.
  const tooBig = child.delegate(signDelegation(w.f.sub,
    delegateDoc(child.envelope.envelopeHash, w.f.subId, w.f.agentId, 40_000)));
  assert.equal(tooBig.ok, false);
  assert.match(tooBig.reason, /exceeds delegating child share/);
  const grand = child.delegate(signDelegation(w.f.sub,
    delegateDoc(child.envelope.envelopeHash, w.f.subId, w.f.agentId, 20_000,
      NOW + 600_000)));
  assert.equal(grand.ok, true, grand.reason);
  const grandchild = grand.gateway!;
  assert.equal(child.budgetState().childShareRemainingMilli, 10_000);
  assert.equal(w.gateway.budgetState().reservedMilli, 30_000); // transfer, not new reservation
  // Grandchild spends inside its share; root ledger debited once.
  const gp = payAs(w.f.agentId, "grand-1");
  const gr = grandchild.call(gp, { capabilityChain: grandChain,
    presenterProof: proofAs(w.f.agent, gp, grandChain, "grand-proof-1") });
  assert.equal(gr.result.verdict, "allow", gr.result.reason);
  assert.equal(gr.result.debitMilli, 8000);
  assert.equal(w.gateway.budgetState().availableMilli, 92_000);
  assert.equal(w.gateway.budgetState().reservedMilli, 22_000);
  // Grandchild expiry: unspent 12k refunds the CHILD share, not root.
  w.clock.t = NOW + 600_001;
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict,
    "allow"); // triggers sweep; parent read debit 100
  assert.equal(child.budgetState().childShareRemainingMilli, 22_000);
  assert.equal(w.gateway.budgetState().reservedMilli, 22_000);
  const gp2 = payAs(w.f.agentId, "grand-2");
  const expired = grandchild.call(gp2, { capabilityChain: grandChain,
    presenterProof: proofAs(w.f.agent, gp2, grandChain, "grand-proof-2") });
  assert.equal(expired.result.reasonCode, "envelope_expired");
});

test("delegation cascade: parent envelope/agent revocation blocks subtree; execute after revoke refused", () => {
  const { w, childChain, delegateDoc, payAs, proofAs } = delegationWorld();
  const del = w.gateway.delegate(signDelegation(w.f.agent,
    delegateDoc(w.gateway.envelope.envelopeHash, w.f.agentId, w.f.subId, 30_000)));
  const child = del.gateway!;
  const cp = payAs(w.f.subId, "child-exec-1");
  const allowed = child.evaluate(cp, { capabilityChain: childChain,
    presenterProof: proofAs(w.f.sub, cp, childChain, "child-proof-x") });
  assert.equal(allowed.verdict, "allow", allowed.reason);
  // Revoke ROOT envelope: child auto path and pending execution die.
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "envelope", w.gateway.envelope.envelopeHash, "cascade-1"))).ok, true);
  assert.equal(child.execute(allowed.executionToken, cp).ok, false);
  const cp2 = payAs(w.f.subId, "child-exec-2");
  const after = child.call(cp2, { capabilityChain: childChain,
    presenterProof: proofAs(w.f.sub, cp2, childChain, "child-proof-y") });
  assert.equal(after.result.reasonCode, "envelope_revoked");
  // Delegation under a revoked parent refused.
  assert.equal(w.gateway.delegate(signDelegation(w.f.agent,
    delegateDoc(w.gateway.envelope.envelopeHash, w.f.agentId, w.f.subId, 1000))).ok, false);

  const d2 = delegationWorld();
  const del2 = d2.w.gateway.delegate(signDelegation(d2.w.f.agent,
    d2.delegateDoc(d2.w.gateway.envelope.envelopeHash, d2.w.f.agentId, d2.w.f.subId, 30_000)));
  const child2 = del2.gateway!;
  assert.equal(d2.w.gateway.budgetState().reservedMilli, 30_000);
  // Revoke root AGENT: child blocked on every path, reservation released.
  assert.equal(d2.w.gateway.revoke(signRevocation(d2.w.f.issuer,
    revokeDoc(d2.w, "agent", d2.w.f.agentId, "cascade-2"))).ok, true);
  assert.equal(d2.w.gateway.budgetState().reservedMilli, 0);
  const cp3 = d2.payAs(d2.w.f.subId, "child-exec-3");
  const blocked = child2.call(cp3, { capabilityChain: d2.childChain,
    presenterProof: d2.proofAs(d2.w.f.sub, cp3, d2.childChain, "child-proof-z") });
  assert.equal(blocked.result.reasonCode, "agent_revoked");
});

test("delegation: install during reservations and child admin acts fenced", () => {
  const { w, delegateDoc } = delegationWorld();
  const del = w.gateway.delegate(signDelegation(w.f.agent,
    delegateDoc(w.gateway.envelope.envelopeHash, w.f.agentId, w.f.subId, 60_000)));
  const child = del.gateway!;
  const shrink = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, actions: ["read", "pay_tool"],
      budget: { capacityMilli: 50_000, perActionDebitCapMilli: 50_000,
        refillMilliPerSecond: 0 } as never })), w.f.policy);
  const refused = w.gateway.installEnvelope(shrink);
  assert.equal(refused.ok, false);
  assert.match(refused.reason, /below live child reservations/);
  assert.equal(w.gateway.budgetState().availableMilli, 100_000);
  assert.equal(w.gateway.budgetState().reservedMilli, 60_000);
  // Child cannot install over the shared ledger, reset the shared halt,
  // or anchor the shared log under its own hash.
  assert.equal(child.installEnvelope(shrink).ok, false);
  assert.equal(child.resetHalt(signHaltReset(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
    envelopeHash: child.envelope.envelopeHash, haltId: hashJson("x"), nonce: "c1",
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 })).ok, false);
  assert.throws(() => child.makeAnchor(), /root-envelope act/);
});

test("delegation: child expiry releases reservation; execute after delegation expiry refused", () => {
  const { w, childChain, delegateDoc, payAs, proofAs } = delegationWorld();
  const del = w.gateway.delegate(signDelegation(w.f.agent,
    delegateDoc(w.gateway.envelope.envelopeHash, w.f.agentId, w.f.subId, 30_000,
      NOW + 11_000)));
  const child = del.gateway!;
  const cp = payAs(w.f.subId, "child-exp-1");
  const allowed = child.evaluate(cp, { capabilityChain: childChain,
    presenterProof: proofAs(w.f.sub, cp, childChain, "child-proof-exp") });
  assert.equal(allowed.verdict, "allow", allowed.reason);
  w.clock.t = NOW + 20_000; // delegation expired, token TTL (300s) not yet
  const exec = child.execute(allowed.executionToken, cp);
  assert.equal(exec.ok, false);
  assert.match(exec.reason, /expired|released/);
  // Reservation swept back to root unreserved.
  assert.equal(w.gateway.budgetState().reservedMilli, 0);
  assert.equal(child.budgetState().childShareRemainingMilli, 0);
});

test("property fuzz: random delegation+spend sequences never debit past root budget", () => {
  const { w, childChain, delegateDoc, payAs, proofAs } = delegationWorld();
  let seed = 0x5eed1234;
  const rand = () => { // mulberry32, deterministic
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const children: AutonomousGateway[] = [];
  let totalDebit = 0;
  let seq = 0;
  for (let step = 0; step < 300; step++) {
    const roll = rand();
    if (roll < 0.25) {
      const share = 1000 + Math.floor(rand() * 20_000);
      const expiry = NOW + (rand() < 0.5 ? 30_000 : 1800_000);
      const del = w.gateway.delegate(signDelegation(w.f.agent,
        delegateDoc(w.gateway.envelope.envelopeHash, w.f.agentId, w.f.subId,
          share, expiry)));
      if (del.ok && del.gateway) children.push(del.gateway);
    } else if (roll < 0.6 && children.length > 0) {
      const child = children[Math.floor(rand() * children.length)];
      const p = payAs(w.f.subId, `fz-child-${++seq}`);
      const r = child.call(p, { capabilityChain: childChain,
        presenterProof: proofAs(w.f.sub, p, childChain, `fz-proof-${seq}`) });
      if (r.result.verdict === "allow") totalDebit += r.result.debitMilli;
    } else if (roll < 0.9) {
      const r = w.gateway.call(w.f.pay(rand() < 0.5 ? "100000" : "500000"),
        { capabilityChain: w.f.chain });
      if (r.result.verdict === "allow") totalDebit += r.result.debitMilli;
    } else {
      w.clock.t += 10_000; // expiry sweeps; refill is 0 in this world
      w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
    }
    const state = w.gateway.budgetState();
    assert.ok(state.availableMilli >= 0, `step ${step}: negative available`);
    assert.ok(state.reservedMilli >= 0 && state.reservedMilli <= state.availableMilli,
      `step ${step}: reserved ${state.reservedMilli} > available ${state.availableMilli}`);
    assert.ok(totalDebit <= 100_000, `step ${step}: total debit ${totalDebit} past root budget`);
  }
  assert.ok(totalDebit > 0);
  assert.equal(w.gateway.budgetState().availableMilli, 100_000 - totalDebit -
    w.gateway.receipts.filter((r) => r.reasonCode === "allow_auto" &&
      r.debitMilli === 100).length * 100);
});

/* ---------------- 4. Anomaly gaming ---------------- */

test("anomaly: refusal-burst suspension auto-resumes; velocity halt does not", () => {
  const w = world({ anomaly: { refusalMax: 3, refusalWindowMs: 60_000 } as never });
  for (let i = 0; i < 3; i++)
    w.gateway.call(w.f.pay("100", { tool: "shell" }), { capabilityChain: w.f.chain });
  assert.equal(w.gateway.halted, true);
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain })
    .result.reasonCode, "anomaly_halt");
  w.clock.t += 60_001; // one refusal window: suspension lapses, no signed reset
  assert.equal(w.gateway.halted, false);
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict,
    "allow");
  assert.ok(w.gateway.receipts.some((r) => r.reasonCode === "halt_auto_resume"));

  const v = world({ anomaly: { velocityMaxAutoActions: 2 } as never });
  v.gateway.call(v.f.read(), { capabilityChain: v.f.chain });
  v.gateway.call(v.f.read(), { capabilityChain: v.f.chain });
  v.gateway.call(v.f.read(), { capabilityChain: v.f.chain });
  assert.equal(v.gateway.halted, true);
  v.clock.t += 3600_000 - 2000;
  assert.equal(v.gateway.halted, true); // velocity halt: signed reset only
});

test("anomaly: signed-reset rate limit stops burst-reset-burst loops", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 1 } as never });
  const cycle = (nonce: string) => {
    w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }); // allow (window cleared)
    w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }); // velocity halt
    assert.equal(w.gateway.halted, true);
    return w.gateway.resetHalt(signHaltReset(w.f.issuer, {
      v: 1, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
      envelopeHash: w.envelope.envelopeHash, haltId: w.gateway.haltId!, nonce,
      issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 }));
  };
  assert.equal(cycle("rr1").ok, true);
  assert.equal(cycle("rr2").ok, true);
  assert.equal(cycle("rr3").ok, true);
  const fourth = cycle("rr4");
  assert.equal(fourth.ok, false);
  assert.match(fourth.reason, /rate limit/);
  assert.equal(w.gateway.halted, true);
  // Human path still available while auto is halted.
  const p = w.messenger();
  assert.equal(w.gateway.call(p, w.f.present(p, 3,
    { evidence: [w.f.memoryEvidence()] })).result.verdict, "allow");
});

test("anomaly: human path cannot poison known-recipient or amount baselines", () => {
  const w = world();
  const human = w.f.pay("1500000");
  assert.equal(w.gateway.call(human, w.f.present(human, 2)).result.verdict, "allow");
  // Recipient was human-approved, not auto-known: novelty debit still applies.
  const auto = w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(auto.result.debitMilli, 8000); // includes 2000 novelty

  const w0 = world();
  const rules = w0.f.doc.rules.map((r) => r.action === "pay_tool"
    ? { ...r, periodLimit: "100000000" } : r);
  const s = world({ anomaly: { spikeFactor: 3, spikeMinAmount: "100000" } as never },
    { rules });
  for (let i = 0; i < 3; i++)
    assert.equal(s.gateway.call(s.f.pay("100000"), { capabilityChain: s.f.chain })
      .result.verdict, "allow");
  for (let i = 0; i < 3; i++) {
    const hp = s.f.pay("900000");
    assert.equal(s.gateway.call(hp, s.f.present(hp, 2)).result.verdict, "allow");
  }
  // If human amounts had entered the baseline, median would be 900k and
  // 400k would pass; baseline is auto-only, so the spike still halts.
  const spiked = s.gateway.call(s.f.pay("400000"), { capabilityChain: s.f.chain });
  assert.equal(spiked.result.verdict, "halt_unknown");
  assert.match(s.gateway.haltReason!, /spike/);
});

test("anomaly: slow drip under velocity still dies on budget (refill bounds sustained rate)", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 3, velocityWindowMs: 60_000 } as never,
    budget: { capacityMilli: 1000, perActionDebitCapMilli: 1000,
      refillMilliPerSecond: 0 } as never });
  let allows = 0;
  for (let i = 0; i < 15; i++) {
    const r = w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
    if (r.result.verdict === "allow") allows++;
    else assert.equal(r.result.reasonCode, "budget_exhausted");
    w.clock.t += 61_000; // drip: never trips velocity
  }
  assert.equal(allows, 10); // 1000 milli / 100 per read, refill 0
  assert.equal(w.gateway.halted, false);
});

/* ---------------- 5. Simulation fidelity ---------------- */

test("simulation: gate projection matches real verdicts; exhaustion index exact", () => {
  const w = world();
  const items = [
    { proposal: w.f.pay("500000"), presented: { capabilityChain: w.f.chain } },
    { proposal: w.f.pay("2000000"), presented: { capabilityChain: w.chain2 } },
    { proposal: w.f.pay("2000000"), presented: { capabilityChain: w.chain2 } },
    { proposal: w.messenger(), presented: { capabilityChain: w.chain2 } },
    { proposal: w.f.pay("4500000"), presented: { capabilityChain: w.chain2 } },
  ];
  const sim = w.gateway.simulate(items);
  assert.equal(sim.gateNotSimulated, false);
  assert.deepEqual(sim.results.map((r) => r.verdict),
    ["allow", "allow", "escalate", "escalate", "refuse"]);
  assert.deepEqual(sim.results.map((r) => r.gateVerdictProjected),
    ["allow", "escalate", "escalate", "escalate", "refuse"]);
  assert.equal(sim.results[1].reasonCode, "allow_auto_tier2");
  assert.equal(sim.results[2].reasonCode, "tier2_auto_not_covered"); // period cap
  assert.equal(sim.results[4].reasonCode, "forbidden");
  assert.equal(sim.stateHashBefore, sim.stateHashAfter);
  // Real sequence gives identical verdicts (sim burned nothing).
  const real = items.map((item) =>
    w.gateway.call(item.proposal, item.presented).result.verdict);
  assert.deepEqual(real, sim.results.map((r) => r.verdict));

  const small = world({ budget: { capacityMilli: 9000, perActionDebitCapMilli: 9000,
    refillMilliPerSecond: 0 } as never });
  const seq = [0, 1, 2].map(() => ({
    proposal: small.f.pay("500000"), presented: { capabilityChain: small.f.chain } }));
  const sim2 = small.gateway.simulate(seq);
  assert.deepEqual(sim2.results.map((r) => r.verdict), ["allow", "escalate", "escalate"]);
  assert.equal(sim2.budgetExhaustionIndex, 1);
  assert.equal(sim2.projectedAvailableMilli, 1000);
  const real2 = seq.map((item) =>
    small.gateway.call(item.proposal, item.presented).result.verdict);
  assert.deepEqual(real2, ["allow", "escalate", "escalate"]);
});

/* ---------------- 6. Receipt / anchor verifier ---------------- */

test("receipt verifier: genuine log recomputes; missing/forged/reordered/anchor breaks detected", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // debit 8000
  w.clock.t += 5000;
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }); // refill +5000, debit 100
  w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 }); // tier2 debit 25000
  const receipts = w.gateway.receipts;
  const opts = { checkerPublicKeyHex: w.f.checker.publicKeyHex,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      initialAvailableMilli: 100_000 } };
  const check = verifyAutonomousReceipts(receipts, opts);
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.totalDebitMilli, 8000 + 100 + 25_000);
  assert.equal(check.finalBudgetAvailableMilli, 100_000 - 8000 + 5000 - 100 - 25_000);
  // Missing middle receipt.
  assert.equal(verifyAutonomousReceipts(
    [receipts[0], receipts[2]], opts).ok, false);
  // Forged debit (hash/signature break).
  const forged = receipts.map((r, i) => i === 0 ? { ...r, debitMilli: 0 } : r);
  assert.equal(verifyAutonomousReceipts(forged, opts).ok, false);
  // Reordered.
  assert.equal(verifyAutonomousReceipts(
    [receipts[1], receipts[0], receipts[2]], opts).ok, false);
  // Anchor pin: truncation and counter rollback.
  const pin = w.gateway.makeAnchor();
  assert.equal(pin.doc.ledgerCounter, w.gateway.ledgerCounter);
  assert.equal(verifyAutonomousReceipts(receipts,
    { ...opts, anchorPin: pin, now: w.clock.t, maxAgeMs: 60_000 }).ok, true);
  assert.equal(verifyAutonomousReceipts(receipts.slice(0, -1),
    { ...opts, anchorPin: pin, now: w.clock.t, maxAgeMs: 60_000 }).ok, false);
  const rolled = verifyAutonomousReceipts(receipts,
    { ...opts, anchorPin: pin, now: w.clock.t, maxAgeMs: 60_000,
      expectedLedgerCounter: (pin.doc.ledgerCounter ?? 1) - 1 });
  assert.equal(rolled.ok, false);
  assert.match(rolled.problems.join(" "), /rollback/);
});

/* ---------------- 7. Clock ---------------- */

test("clock: within-skew jump refills at most to capacity; poisoned display does not refill", () => {
  const w = world({ budget: { capacityMilli: 10_000, perActionDebitCapMilli: 10_000 } as never,
    maxClockSkewMs: 60_000 });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // debit 8000, 2000 left
  w.clock.t += 60_000; // exactly at skew bound: logical time advances
  assert.equal(w.gateway.budgetState().availableMilli, 10_000); // capped, never above
  const w2 = world({ budget: { capacityMilli: 10_000, perActionDebitCapMilli: 10_000 } as never,
    maxClockSkewMs: 60_000 });
  w2.gateway.call(w2.f.pay("500000"), { capabilityChain: w2.f.chain });
  w2.clock.t += 3600_000; // beyond skew: poisoned
  assert.equal(w2.gateway.budgetState().availableMilli, 2000); // display does not refill
  assert.equal(w2.gateway.call(w2.f.read(), { capabilityChain: w2.f.chain })
    .result.reasonCode, "clock_future_skew");
});

test("clock: idle longer than skew halts until issuer-signed recovery; replay/backward refused", () => {
  const w = world({ maxClockSkewMs: 60_000 });
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain });
  w.clock.t += 3600_000 - 2000; // idle ~1h, skew 60s, envelope still valid
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain })
    .result.reasonCode, "clock_future_skew");
  const recoveryDoc = (nonce: string, targetMs = w.clock.t) => ({
    v: 1 as const, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
    envelopeHash: w.envelope.envelopeHash, targetMs, nonce,
    issuedAt: targetMs - 1000, expiresAt: targetMs + 300_000 });
  assert.equal(w.gateway.recoverClock(signClockRecovery(w.f.agent,
    recoveryDoc("clk-1"))).ok, false); // wrong signer
  assert.equal(w.gateway.recoverClock(signClockRecovery(w.f.issuer,
    recoveryDoc("clk-2", EVAL))).ok, false); // backward target
  const ok = w.gateway.recoverClock(signClockRecovery(w.f.issuer, recoveryDoc("clk-3")));
  assert.equal(ok.ok, true, ok.reason);
  assert.equal(w.gateway.recoverClock(signClockRecovery(w.f.issuer,
    recoveryDoc("clk-3"))).ok, false); // nonce replay
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }).result.verdict,
    "allow");
  assert.ok(w.gateway.receipts.some((r) => r.kind === "clock_recovery"));
});

test("clock: decay during halt is normal capped decay, not a refill loophole", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 1 } as never,
    budget: { capacityMilli: 10_000, perActionDebitCapMilli: 10_000 } as never });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // debit 8000
  w.gateway.call(w.f.read(), { capabilityChain: w.f.chain }); // velocity halt
  assert.equal(w.gateway.halted, true);
  w.clock.t += 3000; // 3s decay during halt: +3000, capped at 10000
  const reset = w.gateway.resetHalt(signHaltReset(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
    envelopeHash: w.envelope.envelopeHash, haltId: w.gateway.haltId!, nonce: "halt-decay",
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 }));
  assert.equal(reset.ok, true, reset.reason);
  assert.equal(w.gateway.budgetState().availableMilli, 2000 + 3000);
  w.clock.t += 3600_000 - 5000;
  assert.ok(w.gateway.budgetState().availableMilli <= 10_000);
});

test("persistence: delegated child resumes after restart; gate restart keeps caps/replay", () => {
  const store = new InMemoryAutonomousStore();
  const { w, childChain, delegateDoc, payAs, proofAs } = delegationWorld();
  // Rebuild root gateway on the store (delegationWorld gateway is in-memory).
  const root = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  const del = root.delegate(signDelegation(w.f.agent,
    delegateDoc(root.envelope.envelopeHash, w.f.agentId, w.f.subId, 30_000)));
  assert.equal(del.ok, true, del.reason);
  const childHash = del.gateway!.envelope.envelopeHash;
  // Restart root; resume child from stored entry and spend its share.
  const root2 = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(root2.budgetState().reservedMilli, 30_000);
  const resumed = root2.resumeDelegatedChild(childHash);
  assert.equal(resumed.ok, true, resumed.reason);
  const cp = payAs(w.f.subId, "child-resumed-1");
  const r = resumed.gateway!.call(cp, { capabilityChain: childChain,
    presenterProof: proofAs(w.f.sub, cp, childChain, "child-resumed-proof") });
  assert.equal(r.result.verdict, "allow", r.result.reason);
  assert.equal(root2.budgetState().availableMilli, 92_000);
  assert.equal(root2.resumeDelegatedChild(hashJson("nope")).ok, false);

  // Gate restart (fresh gate state) + engine store: Tier 2 spend cap and
  // call replay survive on engine records alone.
  const store2 = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store: store2 });
  const p = w2.f.pay("2000000");
  assert.equal(w2.gateway.call(p, { capabilityChain: w2.chain2 }).result.verdict, "allow");
  const freshGate = new ApprovalGate(w2.f.policy, { now: () => w2.clock.t,
    checkerKey: w2.f.checker, sessionAgentId: w2.f.agentId, sessionKey: w2.f.agent });
  const gwFreshGate = new AutonomousGateway(freshGate, w2.envelope,
    { now: () => w2.clock.t, checkerKey: w2.f.checker, store: store2 });
  assert.equal(gwFreshGate.call(p, { capabilityChain: w2.chain2 }).result.reasonCode,
    "call_replay");
  const split = gwFreshGate.call(w2.f.pay("2000000"), { capabilityChain: w2.chain2 });
  assert.equal(split.result.verdict, "escalate"); // combined period cap from engine spend
  assert.match(split.result.reason, /period limit/);
});

test("persistence: policy rotation successor inherits budget instead of refilling", async () => {
  const { compilePolicy } = await import("../src/policy.ts");
  const { DOMAINS, signed } = await import("../src/keys.ts");
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // debit 8000
  const nextDoc = { ...w.f.doc, version: 2, issuedAt: NOW + 1000 };
  const nextPolicy = compilePolicy(signed(w.f.issuer, DOMAINS.policy, nextDoc), w.f.trusted);
  const nextEnvelope = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    { ...envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 1 }),
      policyHash: nextPolicy.policyHash, issuedAt: NOW + 1000 }), nextPolicy);
  const nextGate = new ApprovalGate(nextPolicy, { now: () => w.clock.t,
    checkerKey: w.f.checker, sessionAgentId: w.f.agentId, sessionKey: w.f.agent });
  const gw2 = new AutonomousGateway(nextGate, nextEnvelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(gw2.budgetState().availableMilli, 92_000); // rotation is not a refill
  assert.ok(gw2.receipts.some((r) => r.reasonCode === "successor_inheritance"));
});
