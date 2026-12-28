import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { ApprovalGate, presenterProofFor, type Proposal } from "../src/gate.ts";
import { DOMAINS, signed } from "../src/keys.ts";
import { compilePolicy, diffPolicy } from "../src/policy.ts";
import { hashJson } from "../src/canonical.ts";
import {
  AUTO_DOMAINS, AutonomousGateway, FileAutonomousStore, InMemoryAutonomousStore,
  compileAutonomousEnvelope, signAutonomousEnvelope, signDelegation,
  signRevocation, verifyAnchorPin, verifyAutonomousReceipts,
  type AutonomousEnvelopeDoc, type AutonomousStateStore, type GatewayOptions,
  type StoredAutonomousState,
} from "../src/autonomous.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";
import { InMemoryAuthorityStore } from "../src/store.ts";

/** REVERSE AUDIT PASS 2 (evidence/store/deployment + claims), feeding on
 * pass 1 intel. BREAK = was exploitable/misclaimed, fix in src/, regression
 * stays here. OBSERVE = documented residual asserted as-is. Yard only. */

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
    askFirstAutoGranted: true,
  };
  return { ...base, ...over,
    budget: { ...base.budget, ...(over.budget ?? {}) },
    anomaly: { ...base.anomaly, ...(over.anomaly ?? {}) } };
}
function world(over: Partial<AutonomousEnvelopeDoc> = {},
  policyOverrides: Parameters<typeof fixture>[0] = {},
  gatewayOpts: Partial<GatewayOptions> = {},
  gateStore?: InMemoryAuthorityStore) {
  const clock = { t: EVAL };
  const f = fixture(policyOverrides, { now: () => clock.t, store: gateStore });
  const doc = envelopeDoc(f, over);
  const signedEnv = signAutonomousEnvelope(f.issuer, doc);
  const envelope = compileAutonomousEnvelope(signedEnv, f.policy);
  const gateway = new AutonomousGateway(f.gate, envelope,
    { now: () => clock.t, checkerKey: f.checker, ...gatewayOpts });
  const cap2Doc: CapabilityDoc = { ...f.capDoc, id: "cap2", maxAmount: "5000000",
    tierCeiling: 2, delegationDepthRemaining: 2 };
  delete (cap2Doc as Record<string, unknown>).recipients;
  const chain2 = [mintCapability(f.issuer, cap2Doc, { policy: f.policy })];
  let seq = 0;
  const exporter = (recipient: string): Proposal => ({
    agentId: f.agentId, callId: `exp2-${++seq}`, tool: "exporter", action: "export_data",
    effect: "data_release", args: { dataset: "synthetic" }, recipient });
  const messenger = (): Proposal => ({
    agentId: f.agentId, callId: `msg2-${++seq}`, tool: "messenger", action: "send_message",
    effect: "irreversible_person", args: { to: "person-x", text: "audit" },
    recipient: "person-x", irreversibleOnPerson: true });
  const childChainFor = (ceiling: 0 | 1 | 2 = 2, id = "child-cap") => {
    const childCap: CapabilityDoc = { ...cap2Doc, id, parentId: "cap2",
      holder: f.subId, holderPublicKeyHex: f.sub.publicKeyHex,
      tierCeiling: ceiling, delegationDepthRemaining: 1 };
    return [chain2[0], mintCapability(f.agent, childCap, { parent: cap2Doc, policy: f.policy })];
  };
  let delSeq = 0;
  const delegate = (gw: AutonomousGateway, over2: Record<string, unknown> = {},
    key = f.agent, parentAgentId = f.agentId) => gw.delegate(signDelegation(key, {
    v: 1, parentEnvelopeHash: gw.envelope.envelopeHash, parentAgentId,
    childAgentId: f.subId, policyHash: f.policy.policyHash, epoch: gw.envelope.doc.epoch,
    actions: ["read", "pay_tool", "export_data"], autoTierCeiling: 2,
    budgetShareMilli: 50_000, issuedAt: NOW, expiresAt: NOW + 1800_000,
    nonce: `ra2-del-${++delSeq}`, ...over2 } as never));
  const proofAsSub = (p: Proposal, chain: ReturnType<typeof childChainFor>, nonce: string) =>
    presenterProofFor(f.sub, { proposal: p, capabilityChain: chain, policy: f.policy,
      nonce, issuedAt: clock.t - 1000, expiresAt: clock.t + 300_000 });
  const revoke = (gw: AutonomousGateway, kind: "envelope" | "agent" | "capability",
    targetId: string, nonce: string) => gw.revoke(signRevocation(f.issuer, {
    v: 1, issuer: f.issuer.name, policyHash: f.policy.policyHash,
    envelopeHash: gw.envelope.envelopeHash, epoch: gw.envelope.doc.epoch,
    targetKind: kind, targetId, nonce, issuedAt: clock.t - 1000,
    expiresAt: clock.t + 300_000 }));
  const humanTier3 = (gw: AutonomousGateway) => {
    const p = messenger();
    const pres = { capabilityChain: chain2, evidence: [f.memoryEvidence()],
      certificate: f.certificateFor(p, 3, { evidence: [f.memoryEvidence()], chain: chain2 }),
      approvalToken: f.tokenFor(p, 3, { evidence: [f.memoryEvidence()], chain: chain2 }),
      presenterProof: f.proofFor(p, f.agent, chain2) };
    // certificate/token must bind the SAME evidence instance set
    const ev = [f.memoryEvidence()];
    pres.evidence = ev;
    pres.certificate = f.certificateFor(p, 3, { evidence: ev, chain: chain2 });
    pres.approvalToken = f.tokenFor(p, 3, { evidence: ev, chain: chain2 });
    const r = gw.evaluate(p, pres);
    assert.equal(r.verdict, "allow", `${r.reasonCode}: ${r.reason}`);
    assert.equal(r.tier, 3);
    return { p, r };
  };
  return { f, clock, doc, signedEnv, envelope, gateway, chain2, cap2Doc,
    exporter, messenger, childChainFor, delegate, proofAsSub, revoke, humanTier3 };
}

/* ---------- pending human token vs approver/gate revocation ---------- */

test("RA2 BREAK approver revocation: pending human token dies when approver revoked after allow", () => {
  const w = world();
  const { p, r } = w.humanTier3(w.gateway);
  assert.equal(r.executionToken!.doc.approver, "ApproverA");
  assert.equal(w.f.gate.revokeApprover("ApproverA", w.f.admin("revoke_approver", "ApproverA")).ok, true);
  const ex = w.gateway.execute(r.executionToken, p);
  assert.equal(ex.ok, false);
  assert.match(ex.reason, /approver.*revoked/i);
  assert.equal(w.gateway.executions().length, 0);
});

test("RA2 BREAK gate pause/cap-revoke: pending tokens (human and auto) die on gate admin acts", () => {
  const w = world();
  const { p, r } = w.humanTier3(w.gateway);
  assert.equal(w.f.gate.pause(w.f.admin("pause")).ok, true);
  assert.equal(w.gateway.execute(r.executionToken, p).ok, false);
  assert.equal(w.gateway.executions().length, 0);

  const w2 = world();
  const pay = w2.f.pay("100000");
  const allowed = w2.gateway.evaluate(pay, { capabilityChain: w2.f.chain });
  assert.equal(allowed.verdict, "allow");
  assert.equal(w2.f.gate.revokeCapability("cap1",
    w2.f.admin("revoke_capability", "cap1")).ok, true);
  const ex2 = w2.gateway.execute(allowed.executionToken, pay);
  assert.equal(ex2.ok, false);
  assert.match(ex2.reason, /capability revoked/i);
  assert.equal(w2.gateway.executions().length, 0);
});

test("RA2 OBSERVE envelope revocation/halt do not kill pending HUMAN token; auto token dies", () => {
  const w = world();
  const { p, r } = w.humanTier3(w.gateway);
  assert.equal(w.revoke(w.gateway, "envelope", w.envelope.envelopeHash, "ra2-env-rev").ok, true);
  // Human approval is independent of the auto envelope: still executes.
  assert.equal(w.gateway.execute(r.executionToken, p).ok, true);
  const w2 = world();
  const pay = w2.f.pay("100000");
  const allowed = w2.gateway.evaluate(pay, { capabilityChain: w2.f.chain });
  assert.equal(w2.revoke(w2.gateway, "envelope", w2.envelope.envelopeHash, "ra2-env-rev2").ok, true);
  assert.equal(w2.gateway.execute(allowed.executionToken, pay).ok, false);
});

/* ---------- anomaly baseline reset ---------- */

test("RA2 BREAK delegation spike baseline: child inherits parent amount baseline, first huge pay halts", () => {
  const w = world({ budget: { capacityMilli: 500_000, perActionDebitCapMilli: 500_000 } as never });
  for (let i = 0; i < 3; i++)
    assert.equal(w.gateway.call(w.f.pay("100000"), { capabilityChain: w.chain2 }).result.verdict, "allow");
  const del = w.delegate(w.gateway, { budgetShareMilli: 200_000 });
  assert.equal(del.ok, true, del.reason);
  const chain = w.childChainFor(2);
  const p: Proposal = { agentId: w.f.subId, callId: "ra2-child-spike", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "2900000", mint: "Mint", recipient: "PayeeA" };
  const r = del.gateway!.call(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra2-child-spike-proof") });
  assert.equal(r.result.reasonCode, "anomaly_halt", r.result.reason);
  assert.equal(w.gateway.executions().length, 3); // only the root baseline pays
});

test("RA2 successor spike narrowing: baseline persists across install (no reset)", () => {
  const w = world({ budget: { capacityMilli: 500_000, perActionDebitCapMilli: 500_000 } as never });
  for (let i = 0; i < 3; i++)
    w.gateway.call(w.f.pay("100000"), { capabilityChain: w.chain2 });
  const next = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, budget: { capacityMilli: 500_000,
      perActionDebitCapMilli: 500_000 } as never,
      anomaly: { spikeFactor: 2, spikeMinAmount: "150000" } as never })), w.f.policy);
  assert.equal(w.gateway.installEnvelope(next).ok, true);
  const r = w.gateway.call(w.f.pay("400000"), { capabilityChain: w.chain2 });
  assert.equal(r.result.reasonCode, "anomaly_halt");
});

test("RA2 BREAK successor velocity narrowing vs pruned window: retained history still counts", () => {
  const w = world({ anomaly: { velocityWindowMs: 1000, velocityMaxAutoActions: 100 } as never,
    budget: { capacityMilli: 500_000, perActionDebitCapMilli: 500_000,
      refillMilliPerSecond: 0 } as never });
  for (let i = 0; i < 6; i++)
    assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
  w.clock.t += 5000; // past the old 1s window: prune would drop the 6 allows
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
  // Narrowing successor: 1h window, max 5. Seven allows in the last hour
  // already exceed it; the next auto action must halt, not sail through
  // because the old window pruned the evidence.
  const next = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, issuedAt: NOW, expiresAt: NOW + 7200_000,
      anomaly: { velocityWindowMs: 3600_000, velocityMaxAutoActions: 5 } as never,
      budget: { capacityMilli: 500_000, perActionDebitCapMilli: 500_000,
        refillMilliPerSecond: 0 } as never })), w.f.policy);
  // expiry extension is widening; ack it properly
  const diffWidening = ["envelope expiry extended"];
  const ack = signed(w.f.issuer, "neuron-authority/autonomous-widening-ack/v1", {
    v: 1, issuer: w.f.issuer.name, oldPolicyHash: w.f.policy.policyHash,
    newPolicyHash: w.f.policy.policyHash, oldEnvelopeHash: w.envelope.envelopeHash,
    newEnvelopeHash: next.envelopeHash,
    wideningHash: hashJson([...diffWidening].sort()), issuedAt: w.clock.t });
  const install = w.gateway.installEnvelope(next, ack as never);
  assert.equal(install.ok, true, install.reason);
  const r = w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(r.result.reasonCode, "anomaly_halt", r.result.reason);
});

test("RA2 anomaly/period windows capped at compile (retention horizon is bounded and stated)", () => {
  const w = world();
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { anomaly: { velocityWindowMs: 8 * 86400_000 } as never })), w.f.policy),
    /window/i);
  assert.throws(() => fixture({ rules: w.f.doc.rules.map((r) => r.action === "pay_tool"
    ? { ...r, periodSeconds: 8 * 86400 } : r) }), /period/i);
});

/* ---------- resume entry binding ---------- */

test("RA2 BREAK resume entry forgery: rewritten ancestors/depth/share/epoch in unsigned store refused or clamped", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const del = w.delegate(w.gateway, { budgetShareMilli: 40_000 });
  assert.equal(del.ok, true, del.reason);
  const childHash = del.gateway!.envelope.envelopeHash;
  // Revoke the root envelope: genuine resume must refuse (cascade).
  assert.equal(w.revoke(w.gateway, "envelope", w.envelope.envelopeHash, "ra2-resume-rev").ok, true);
  assert.equal(w.gateway.resumeDelegatedChild(childHash).ok, false);
  // Attacker with unsigned-store write erases ancestors, inflates depth
  // and share, spoofs epoch in the stored entry doc.
  const snap = store.snapshot(`auto:${w.f.agentId}`)!;
  const forged = structuredClone(snap);
  const entry = forged.state.children[0] as unknown as Record<string, unknown>;
  entry.ancestorEnvelopeHashes = [];
  entry.ancestorAgentIds = [];
  entry.delegationDepthRemaining = 99;
  entry.shareRemainingMilli = 40_000; // keep reserved sum invariant
  (entry.doc as Record<string, unknown>).epoch = 999;
  (entry.doc as Record<string, unknown>).autoTierCeiling = 2;
  forged.counter += 1; forged.state.counter = forged.counter;
  store.transact(`auto:${w.f.agentId}`, () => ({ result: undefined, next: forged }));
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  const resumed = restarted.resumeDelegatedChild(childHash);
  assert.equal(resumed.ok, false, resumed.reason);
});

test("RA2 resume genuine entry after restart still works and depth is root-bound", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const del = w.delegate(w.gateway, { budgetShareMilli: 40_000 });
  assert.equal(del.ok, true, del.reason);
  const childHash = del.gateway!.envelope.envelopeHash;
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  const resumed = restarted.resumeDelegatedChild(childHash);
  assert.equal(resumed.ok, true, resumed.reason);
  assert.equal(resumed.gateway!.envelope.doc.epoch, 1);
  assert.ok(resumed.gateway!.envelope.delegationDepthRemaining <= 1);
  const chain = w.childChainFor(2);
  const p: Proposal = { agentId: w.f.subId, callId: "ra2-resumed-read", tool: "search",
    action: "read", effect: "read", args: { q: "x" } };
  const r = resumed.gateway!.call(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra2-resumed-proof") });
  assert.equal(r.result.verdict, "allow", r.result.reason);
});

/* ---------- checkpoint / anchor / verifier evidence ---------- */

test("RA2 BREAK checkpoint budgetAvailable forgery with empty retained log detected against pin", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  assert.equal(typeof pin.doc.budgetAvailableMilli, "number");
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(pin).ok, true);
  assert.equal(w.gateway.receipts.length, 0);
  const cp = w.gateway.receiptCheckpoint;
  const forgedCp = { ...cp, budgetAvailableMilli: 100_000 };
  const check = verifyAutonomousReceipts([], {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: forgedCp, now: w.clock.t,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      initialAvailableMilli: 100_000 } });
  assert.equal(check.ok, false, check.problems.join("; "));
  assert.match(check.problems.join(";"), /budgetAvailable/);
  const genuine = verifyAutonomousReceipts([], {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: cp, now: w.clock.t,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      initialAvailableMilli: 100_000 } });
  assert.equal(genuine.ok, true, genuine.problems.join("; "));
});

test("RA2 BREAK old-pin prune: pin without totalDebit/budget binding cannot prune; new pin catches forged checkpoint", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  const oldDoc = { ...pin.doc } as Record<string, unknown>;
  delete oldDoc.totalDebitMilli;
  delete oldDoc.budgetAvailableMilli;
  const oldPin = signed(w.f.checker, AUTO_DOMAINS.anchor, oldDoc as never);
  const prune = w.gateway.pruneReceiptsBelowAnchor(oldPin as never);
  assert.equal(prune.ok, false);
  assert.match(prune.reason, /totalDebit|budgetAvailable|old|pre-/i);
  // Genuine prune under the new pin, forge checkpoint, verify under new pin.
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(pin).ok, true);
  const cp = w.gateway.receiptCheckpoint;
  const forged = { ...cp, totalDebitMilli: 0, budgetAvailableMilli: 100_000 };
  const check = verifyAutonomousReceipts([], {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: forged, now: w.clock.t });
  assert.equal(check.ok, false);
  // Old pin verification still warns loudly instead of silently trusting.
  const oldCheck = verifyAnchorPin(oldPin as never, [],
    { checkerPublicKeyHex: w.f.checker.publicKeyHex, now: w.clock.t,
      maxAgeMs: 600_000, checkpoint: cp });
  assert.ok(oldCheck.warnings.some((x) => /not bound|trusted/i.test(x)),
    oldCheck.warnings.join("; "));
});

test("RA2 BREAK verifier consistency: checker-signed nonsense receipts refused (kind/tier/verdict/epoch/envelope)", () => {
  const w = world();
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const genuine = w.gateway.receipts[0];
  const resign = (over: Record<string, unknown>) => {
    const unsigned = { ...genuine, ...over } as Record<string, unknown>;
    delete unsigned.receiptHash; delete unsigned.signatureHex;
    const receiptHash = hashJson(unsigned);
    const sig = signed(w.f.checker, AUTO_DOMAINS.receipt,
      { ...unsigned, receiptHash } as never);
    return { ...unsigned, receiptHash, signatureHex: sig.signatureHex } as never;
  };
  const opts = { checkerPublicKeyHex: w.f.checker.publicKeyHex,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      initialAvailableMilli: 100_000 } };
  assert.equal(verifyAutonomousReceipts([genuine], opts).ok, true);
  // Tier 3 allow claiming an auto debit (Tier 3 is human-only, debit 0).
  assert.equal(verifyAutonomousReceipts(
    [resign({ tier: 3, debitMilli: 5000, auto: true })], opts).ok, false);
  // Refuse verdict carrying a debit.
  assert.equal(verifyAutonomousReceipts(
    [resign({ verdict: "refuse", debitMilli: 5000 })], opts).ok, false);
  // Admin kind claiming allow + debit + callId.
  assert.equal(verifyAutonomousReceipts(
    [resign({ kind: "revocation", verdict: "allow", debitMilli: 5000 })], opts).ok, false);
  // Unknown kind / tier out of range / malformed envelope hash.
  assert.equal(verifyAutonomousReceipts([resign({ kind: "mint" })], opts).ok, false);
  assert.equal(verifyAutonomousReceipts([resign({ tier: 9 })], opts).ok, false);
  assert.equal(verifyAutonomousReceipts(
    [resign({ envelopeHash: "not-a-hash" })], opts).ok, false);
  // Epoch jump without an envelope_install receipt.
  const second = resign({ seq: 1, prevHash: genuine.receiptHash, epoch: 7,
    callId: "ra2-epoch-jump" });
  assert.equal(verifyAutonomousReceipts([genuine, second], opts).ok, false);
  // Budget available above capacity on an install segment reset.
  assert.equal(verifyAutonomousReceipts(
    [resign({ kind: "envelope_install", verdict: "install", tier: 4, callId: null,
      debitMilli: 0, auto: false, budgetAvailableMilli: 999_999 })], opts).ok, false);
  // Receipt time going backwards.
  const back = resign({ seq: 1, prevHash: genuine.receiptHash, at: genuine.at - 5000,
    callId: "ra2-backwards" });
  assert.equal(verifyAutonomousReceipts([genuine, back], opts).ok, false);
});

test("RA2 verifier labelling loudness: no-pin / no-budget-params / unchecked budgetStateHash all warned", () => {
  const w = world();
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const pin = w.gateway.makeAnchor();
  const bare = verifyAutonomousReceipts(w.gateway.receipts,
    { checkerPublicKeyHex: w.f.checker.publicKeyHex });
  assert.equal(bare.ok, true);
  assert.ok(bare.warnings.some((x) => /truncation/i.test(x)), bare.warnings.join(";"));
  assert.ok(bare.warnings.some((x) => /budget.*not|not.*recompute/i.test(x)),
    bare.warnings.join(";"));
  const pinned = verifyAutonomousReceipts(w.gateway.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin, now: w.clock.t });
  assert.equal(pinned.ok, true, pinned.problems.join(";"));
  assert.ok(pinned.warnings.some((x) => /budgetStateHash/i.test(x)),
    pinned.warnings.join(";"));
  const cpNoPin = verifyAutonomousReceipts([], {
    checkerPublicKeyHex: w.f.checker.publicKeyHex,
    checkpoint: { receiptCount: 5, headHash: "a".repeat(64), totalDebitMilli: 0,
      budgetAvailableMilli: 100_000, at: EVAL, refillRemainderMilli: 0 } });
  assert.ok(cpNoPin.warnings.some((x) => /trusted unsigned/i.test(x)));
});

/* ---------- executor semantics ---------- */

class FailCommitStore implements AutonomousStateStore {
  readonly label = "ra2 fail-commit wrapper";
  failNextCommit = false;
  #inner = new InMemoryAutonomousStore();
  transact<T>(key: string, fn: (stored: StoredAutonomousState | null) =>
    { result: T; next: StoredAutonomousState | null }): T {
    if (this.failNextCommit) {
      this.failNextCommit = false;
      const { result, next } = fn(this.#inner.snapshot(key));
      if (next !== null) throw new Error("simulated commit failure");
      return result;
    }
    return this.#inner.transact(key, fn);
  }
  snapshot(key: string): StoredAutonomousState | null { return this.#inner.snapshot(key); }
}

test("RA2 BREAK call() execute-commit-throw: result+token returned for recovery, restart executes exactly once", () => {
  const store = new FailCommitStore();
  const w = world({}, {}, { store });
  // Fail only the execute burn commit: evaluate commits first.
  const orig = store.transact.bind(store);
  let calls = 0;
  store.transact = ((key: string, fn: never) => {
    calls++;
    if (calls === 2) store.failNextCommit = true;
    return orig(key, fn);
  }) as never;
  const p = w.f.pay("100000");
  const r = w.gateway.call(p, { capabilityChain: w.f.chain });
  assert.equal(r.result.verdict, "allow");
  assert.equal(r.execution?.ok, false);
  assert.match(r.execution!.reason, /commit|restart|recover/i);
  assert.ok(r.result.executionToken, "token handed back for post-restart recovery");
  assert.equal(w.gateway.executions().length, 0); // executor never ran
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(restarted.execute(r.result.executionToken, p).ok, true);
  assert.equal(restarted.execute(r.result.executionToken, p).ok, false);
  assert.equal(restarted.executions().length, 1);
});

test("RA2 executor partial failure: outcome labelled UNKNOWN, token burned, no execution record claimed", () => {
  let ran = 0;
  const w = world({}, {}, { executor: () => { ran++; throw new Error("partial write then crash"); } });
  const r = w.gateway.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  assert.equal(ran, 1);
  assert.equal(r.execution?.ok, false);
  assert.match(r.execution!.reason, /UNKNOWN|unknown outcome/i);
  assert.equal(w.gateway.executions().length, 0);
  // Retry with same token refused (single-use burn stands).
  assert.equal(w.gateway.execute(r.result.executionToken,
    w.f.pay("100000")).ok, false);
});

test("RA2 BREAK async executor: thenable return is not success, rejection handled, outcome UNKNOWN", async () => {
  let settled = false;
  const w = world({}, {}, { executor: () => new Promise((_, reject) =>
    setTimeout(() => { settled = true; reject(new Error("async boom")); }, 5)) });
  const r = w.gateway.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  assert.equal(r.execution?.ok, false);
  assert.match(r.execution!.reason, /async|thenable|UNKNOWN/i);
  assert.equal(w.gateway.executions().length, 0);
  await new Promise((res) => setTimeout(res, 30));
  assert.equal(settled, true); // rejection was caught, process survived
});

/* ---------- delegation cycles / self ---------- */

test("RA2 delegation cycles and self-delegation cannot widen (depth/share/ceiling only shrink)", () => {
  const w = world();
  assert.equal(w.delegate(w.gateway, { childAgentId: w.f.agentId }).ok, false); // self
  const del = w.delegate(w.gateway, { budgetShareMilli: 60_000 });
  assert.equal(del.ok, true, del.reason);
  // Child delegates back to the root agent (cycle): allowed only as a
  // narrower transfer from the child's own share, ask-first stripped.
  const back = w.delegate(del.gateway!, { childAgentId: w.f.agentId,
    budgetShareMilli: 20_000, autoTierCeiling: 1, actions: ["read"] },
    w.f.sub, w.f.subId);
  assert.equal(back.ok, true, back.reason);
  assert.equal(back.gateway!.envelope.doc.askFirstAutoGranted, false);
  assert.equal(back.gateway!.envelope.doc.autoTierCeiling, 1);
  assert.equal(back.gateway!.budgetState().childShareRemainingMilli, 20_000);
  assert.equal(del.gateway!.budgetState().childShareRemainingMilli, 40_000);
  // Depth exhausted at the next hop (root depth 2).
  const again = w.delegate(back.gateway!, { childAgentId: w.f.subId,
    budgetShareMilli: 10_000, autoTierCeiling: 1, actions: ["read"] },
    w.f.agent, w.f.agentId);
  assert.equal(again.ok, false);
  assert.match(again.reason, /depth/i);
});

/* ---------- registry-union availability fallout ---------- */

test("RA2 registry-union fallout: legit broader rule over-tiers auto (fail closed), human path still works, warning loud", () => {
  const probe = world();
  const rules = probe.f.doc.rules.map((r) => r.action === "pay_tool"
    ? { ...r, effects: ["money", "external_send"] as never, autoTierCeiling: 0 as const } : r);
  const w = world({ autoTierCeiling: 1 }, { rules });
  assert.ok(w.envelope.warnings.some((x) => /union|narrower|broader/i.test(x)),
    w.envelope.warnings.join("; "));
  const auto = w.gateway.call(w.f.pay("100000"), { capabilityChain: w.chain2 });
  assert.notEqual(auto.result.verdict, "allow");
  assert.equal(auto.result.tier, 2);
  assert.equal(w.gateway.executions().length, 0);
  // Human path: gate tier is 1 (registry), presented token path allows.
  const p = w.f.pay("100000");
  const ev: never[] = [];
  const pres = { capabilityChain: w.chain2, evidence: ev,
    certificate: w.f.certificateFor(p, 2, { chain: w.chain2 }),
    approvalToken: w.f.tokenFor(p, 2, { chain: w.chain2 }),
    presenterProof: w.f.proofFor(p, w.f.agent, w.chain2) };
  const human = w.gateway.call(p, pres);
  assert.equal(human.result.verdict, "allow", human.result.reason);
  assert.equal(human.execution?.ok, true);
});

/* ---------- bare-constructor policy rotation ---------- */

test("RA2 BREAK bare-constructor policy rotation: widened successor policy refused without ack, acked rotation inherits", () => {
  const store = new InMemoryAutonomousStore();
  const gateStore = new InMemoryAuthorityStore({ sharedInstance: true });
  const w = world({}, {}, { store }, gateStore);
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const spent = w.gateway.budgetState().availableMilli;
  // Successor policy widens periodLimit 3M -> 9M and drops the huge-pay forbid.
  const nextDoc = { ...w.f.doc, version: 2, supersedesHash: w.f.policy.policyHash,
    issuedAt: NOW + 500, expiresAt: NOW + 86_400_000,
    rules: w.f.doc.rules.map((r) => r.action === "pay_tool"
      ? { ...r, periodLimit: "9000000", maxAmount: "9000000" } : r),
    forbids: w.f.doc.forbids.filter((x) => x.id !== "no-huge-pay") };
  const nextPolicy = compilePolicy(signed(w.f.issuer, DOMAINS.policy, nextDoc), w.f.trusted);
  const nextEnvDoc = envelopeDoc(w.f, { epoch: 2, issuedAt: NOW + 500,
    policyHash: nextPolicy.policyHash });
  const nextEnv = compileAutonomousEnvelope(
    signAutonomousEnvelope(w.f.issuer, nextEnvDoc), nextPolicy);
  const nextGate = new ApprovalGate(nextPolicy, { now: () => w.clock.t,
    checkerKey: w.f.checker, sessionAgentId: w.f.agentId, sessionKey: w.f.agent,
    store: gateStore, predecessorPolicyHash: w.f.policy.policyHash });
  assert.throws(() => new AutonomousGateway(nextGate, nextEnv,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }),
    /policy.*widen|widen.*ack/i);
  // With the issuer-signed policy widening ack naming the exact list: ok,
  // and the ledger (spent budget) is inherited, not refilled.
  const diff = diffPolicy(w.f.doc, nextDoc as never);
  assert.ok(diff.widening.length > 0);
  const ack = signed(w.f.issuer, DOMAINS.wideningAck, {
    v: 1, issuer: w.f.issuer.name, oldPolicyHash: w.f.policy.policyHash,
    newPolicyHash: nextPolicy.policyHash,
    wideningHash: hashJson([...diff.widening].sort()), issuedAt: NOW + 500 });
  const rotated = new AutonomousGateway(nextGate, nextEnv,
    { now: () => w.clock.t, checkerKey: w.f.checker, store,
      policyWideningAck: ack as never });
  assert.equal(rotated.budgetState().availableMilli, spent);
  assert.equal(rotated.budgetState().epoch, 2);
});

test("RA2 bare-constructor narrowing policy rotation inherits without ack", () => {
  const store = new InMemoryAutonomousStore();
  const gateStore = new InMemoryAuthorityStore({ sharedInstance: true });
  const w = world({}, {}, { store }, gateStore);
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const spent = w.gateway.budgetState().availableMilli;
  const nextDoc = { ...w.f.doc, version: 2, supersedesHash: w.f.policy.policyHash,
    issuedAt: NOW + 500,
    rules: w.f.doc.rules.map((r) => r.action === "pay_tool"
      ? { ...r, periodLimit: "2000000" } : r) };
  const nextPolicy = compilePolicy(signed(w.f.issuer, DOMAINS.policy, nextDoc), w.f.trusted);
  const nextEnv = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, issuedAt: NOW + 500,
      policyHash: nextPolicy.policyHash })), nextPolicy);
  const nextGate = new ApprovalGate(nextPolicy, { now: () => w.clock.t,
    checkerKey: w.f.checker, sessionAgentId: w.f.agentId, sessionKey: w.f.agent,
    store: gateStore, predecessorPolicyHash: w.f.policy.policyHash });
  const rotated = new AutonomousGateway(nextGate, nextEnv,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(rotated.budgetState().availableMilli, spent);
});

/* ---------- token replay across partitions ---------- */

test("RA2 BREAK token replay across store partitions and no-store twins refused (ledger binding)", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store, storeKey: "partition-a" });
  const twin = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store, storeKey: "partition-b" });
  const p = w.f.pay("100000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(allowed.verdict, "allow");
  const cross = twin.execute(allowed.executionToken, p);
  assert.equal(cross.ok, false);
  assert.match(cross.reason, /ledger|partition|binding/i);
  assert.equal(w.gateway.execute(allowed.executionToken, p).ok, true);
  assert.equal(w.gateway.executions().length, 1);

  const w2 = world(); // no store
  const twin2 = new AutonomousGateway(w2.f.gate, w2.envelope,
    { now: () => w2.clock.t, checkerKey: w2.f.checker });
  const p2 = w2.f.pay("100000");
  const allowed2 = w2.gateway.evaluate(p2, { capabilityChain: w2.f.chain });
  assert.equal(twin2.execute(allowed2.executionToken, p2).ok, false);
  assert.equal(w2.gateway.execute(allowed2.executionToken, p2).ok, true);
});

/* ---------- same-store admin propagation ---------- */

test("RA2 admin/revocation propagation: second gateway on same store sees revoke+halt on next op", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const other = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(other.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
  assert.equal(w.revoke(w.gateway, "agent", w.f.agentId, "ra2-prop-rev").ok, true);
  const r = other.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "refuse");
  assert.equal(r.result.reasonCode, "agent_revoked");
});

/* ---------- two-process combined period cap + revocation ---------- */

test("RA2 two processes: combined period cap holds across processes; revocation propagates", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ra2-proc-"));
  const path = join(dir, "ledger.json");
  const w = world({ budget: { capacityMilli: 500_000, perActionDebitCapMilli: 500_000,
    refillMilliPerSecond: 0 } as never });
  const config = {
    signedPolicy: w.f.signedPolicy, trusted: [[w.f.issuer.name, w.f.issuer.publicKeyHex]],
    signedEnv: w.signedEnv, checker: w.f.checker, agent: w.f.agent,
    issuer: w.f.issuer, agentId: w.f.agentId, chain: w.chain2,
    storePath: path, now: EVAL, envelopeHash: w.envelope.envelopeHash,
    policyHash: w.f.policy.policyHash,
  };
  const configPath = join(dir, "config.json");
  writeFileSync(configPath, JSON.stringify(config));
  const autoUrl = new URL("../src/autonomous.ts", import.meta.url).href;
  const gateUrl = new URL("../src/gate.ts", import.meta.url).href;
  const policyUrl = new URL("../src/policy.ts", import.meta.url).href;
  const childScript = join(dir, "child.mjs");
  writeFileSync(childScript, `
import { readFileSync } from "node:fs";
import { AutonomousGateway, FileAutonomousStore, compileAutonomousEnvelope, signRevocation } from ${JSON.stringify(autoUrl)};
import { ApprovalGate } from ${JSON.stringify(gateUrl)};
import { compilePolicy } from ${JSON.stringify(policyUrl)};
const cfg = JSON.parse(readFileSync(process.argv[2], "utf8"));
const mode = process.argv[3]; const prefix = process.argv[4];
const policy = compilePolicy(cfg.signedPolicy, new Map(cfg.trusted));
const gate = new ApprovalGate(policy, { now: () => cfg.now, checkerKey: cfg.checker,
  sessionAgentId: cfg.agentId, sessionKey: cfg.agent });
const envelope = compileAutonomousEnvelope(cfg.signedEnv, policy);
const gw = new AutonomousGateway(gate, envelope, { now: () => cfg.now,
  checkerKey: cfg.checker,
  store: new FileAutonomousStore(cfg.storePath, { stateKey: cfg.checker, lockTimeoutMs: 20000 }) });
if (mode === "revoke") {
  const r = gw.revoke(signRevocation(cfg.issuer, { v: 1, issuer: cfg.issuer.name,
    policyHash: cfg.policyHash, envelopeHash: cfg.envelopeHash, epoch: 1,
    targetKind: "agent", targetId: cfg.agentId, nonce: "ra2-proc-rev",
    issuedAt: cfg.now - 1000, expiresAt: cfg.now + 300000 }));
  console.log(JSON.stringify({ revokeOk: r.ok }));
} else {
  const p = { agentId: cfg.agentId, callId: prefix + "-pay", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "2000000", mint: "Mint", recipient: "PayeeA" };
  const r = gw.call(p, { capabilityChain: cfg.chain });
  console.log(JSON.stringify({ verdict: r.result.verdict, code: r.result.reasonCode,
    executed: r.execution?.ok ?? false }));
}
`);
  const run = (mode: string, prefix: string) => new Promise<Record<string, unknown>>(
    (resolve, reject) => {
      const child = spawn(process.execPath, [childScript, configPath, mode, prefix],
        { stdio: ["ignore", "pipe", "pipe"] });
      let out = ""; let err = "";
      child.stdout.on("data", (d) => { out += d; });
      child.stderr.on("data", (d) => { err += d; });
      child.on("error", reject);
      child.on("close", (code) => code === 0
        ? resolve(JSON.parse(out.trim().split("\n").pop()!))
        : reject(new Error(err || `exit ${code}`)));
    });
  // Parallel Tier 2 pays of 2,000,000 each; signed period cap is 3,000,000.
  // Gate spend is per-process; engine ledger spend is shared. Exactly one
  // may allow+execute.
  const [a, b] = await Promise.all([run("pay", "proc-a"), run("pay", "proc-b")]);
  assert.equal([a, b].filter((x) => x.verdict === "allow" && x.executed).length, 1,
    JSON.stringify([a, b]));
  // Revocation in a third process binds a fourth process on its next op.
  const rev = await run("revoke", "proc-c");
  assert.equal(rev.revokeOk, true);
  const after = await run("pay", "proc-d");
  assert.equal(after.verdict, "refuse");
  assert.equal(after.code, "agent_revoked");
});

/* ---------- claims audit ---------- */

test("RA2 claims: README/package/demo state zero-human exceptions and current counts, no stronger claim", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const cli = readFileSync(join(root, "src/cli.ts"), "utf8");
  // Every human-touch exception named precisely.
  for (const phrase of ["Tier 3", "halt reset", "widening ack", "revocation",
    "expiry", "clock recovery", "capability"])
    assert.ok(readme.toLowerCase().includes(phrase.toLowerCase()), phrase);
  assert.match(readme, /zero human per\s+action/i);
  assert.match(readme, /exception/i);
  assert.doesNotMatch(readme, /independently recomputes/);
  assert.doesNotMatch(pkg.description, /zero per-action human(?!.*Tier 3)/s);
  assert.match(pkg.description, /Tier 3/);
  assert.doesNotMatch(cli, /zero per-action human\.(?! Exceptions)/);
  // Test-count claim in README matches the wired suite files' test count
  // is asserted by the suite itself running; here: no stale 158 claim.
  assert.doesNotMatch(readme, /= 158\)/);
  assert.doesNotMatch(readme, /94 builder tests pass/);
});
