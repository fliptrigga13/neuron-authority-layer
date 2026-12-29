import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { type Proposal } from "../src/gate.ts";
import {
  AutonomousGateway, FileAutonomousStore, InMemoryAutonomousStore,
  compileAutonomousEnvelope, signAutonomousEnvelope, signAutonomousWideningAck,
  signClockRecovery, signDelegation, signHaltReset, signRevocation,
  verifyAnchorPin, verifyAutonomousReceipts, diffAutonomousEnvelope,
  type AutonomousEnvelopeDoc, type GatewayOptions,
} from "../src/autonomous.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

/** Round 3 final hardening adversarial tests. Synthetic yard only. */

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
  const successor = (over2: Partial<AutonomousEnvelopeDoc> = {},
    opts: Partial<GatewayOptions> = {}) => {
    const env2 = compileAutonomousEnvelope(
      signAutonomousEnvelope(f.issuer, envelopeDoc(f, { ...over, epoch: 2, ...over2 })), f.policy);
    return { env2, gw: new AutonomousGateway(f.gate, env2,
      { now: () => clock.t, checkerKey: f.checker, ...gatewayOpts, ...opts }) };
  };
  return { f, clock, doc, envelope, gateway, chain2, cap2Doc, exporter, messenger, successor };
}
const revokeDoc = (w: ReturnType<typeof world>, kind: "envelope" | "agent" | "capability",
  targetId: string, nonce: string) => ({
  v: 1 as const, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
  envelopeHash: w.gateway.envelope.envelopeHash, epoch: w.gateway.envelope.doc.epoch,
  targetKind: kind, targetId, nonce, issuedAt: w.clock.t - 1000,
  expiresAt: w.clock.t + 300_000,
});
const resetDoc = (w: ReturnType<typeof world>, envelopeHash: string, haltId: string,
  nonce: string) => ({
  v: 1 as const, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
  envelopeHash, haltId, nonce,
  issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000,
});

/* ---------- 1. Multi-process / multi-instance file store ---------- */

test("file store: two store instances interleaved never double-spend or lose a burn", () => {
  const dir = mkdtempSync(join(tmpdir(), "auto-r3-"));
  const path = join(dir, "ledger.json");
  const w = world({ budget: { capacityMilli: 15_000, perActionDebitCapMilli: 15_000,
    refillMilliPerSecond: 0 } as never });
  const mk = () => new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker,
      store: new FileAutonomousStore(path, { stateKey: w.f.checker }) });
  const a = mk(); // genesis on empty store
  const b = mk(); // genesis race loser adopts, does not refill
  assert.equal(b.budgetState().availableMilli, 15_000);
  const p1 = w.f.pay("500000");
  assert.equal(a.call(p1, { capabilityChain: w.f.chain }).result.verdict, "allow"); // -8000
  assert.equal(b.budgetState().availableMilli, 7000);
  assert.equal(b.call(p1, { capabilityChain: w.f.chain }).result.reasonCode, "call_replay");
  assert.equal(b.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.verdict,
    "allow"); // -6000, 1000 left
  assert.equal(a.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.reasonCode,
    "budget_exhausted"); // shared ledger, not doubled
  assert.equal(a.budgetState().availableMilli, 1000);
  assert.equal(a.executions().length + b.executions().length, 2);
});

test("file store: live-owner lock is never stolen (timeout fails closed); dead-owner lock recovers", () => {
  const dir = mkdtempSync(join(tmpdir(), "auto-r3-lock-"));
  const path = join(dir, "ledger.json");
  const w = world();
  const store = new FileAutonomousStore(path, { stateKey: w.f.checker,
    lockTimeoutMs: 250, staleLockMs: 10 });
  const gw = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
  const stateBefore = readFileSync(path, "utf8");
  // Simulate a slow live holder: our own pid, ancient mtime. Round 2
  // stole this on age alone and could double-commit.
  writeFileSync(`${path}.lock`, `${process.pid}:slow-holder`);
  const old = new Date(Date.now() - 600_000);
  utimesSync(`${path}.lock`, old, old);
  assert.throws(() => gw.call(w.f.read(), { capabilityChain: w.chain2 }),
    /lock timeout.*fail closed/);
  assert.equal(readFileSync(path, "utf8"), stateBefore); // no commit, no rollback
  // Dead owner: crashed holder's lock is stolen and work resumes.
  const dead = spawnSync(process.execPath, ["-e", ""]);
  writeFileSync(`${path}.lock`, `${dead.pid}:crashed-holder`);
  utimesSync(`${path}.lock`, old, old);
  const gw2 = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker,
      store: new FileAutonomousStore(path, { stateKey: w.f.checker,
        lockTimeoutMs: 2000, staleLockMs: 10 }) });
  assert.equal(gw2.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
});

test("file store: copied-file fork merged back is detected, never silently adopted", () => {
  const dir = mkdtempSync(join(tmpdir(), "auto-r3-fork-"));
  const pathA = join(dir, "a.json"); const pathB = join(dir, "b.json");
  const w = world();
  const mk = (path: string) => new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker,
      store: new FileAutonomousStore(path, { stateKey: w.f.checker }) });
  const a = mk(pathA);
  copyFileSync(pathA, pathB); // fork the ledger file
  const b = mk(pathB);
  assert.equal(a.call(w.f.pay("500000"), { capabilityChain: w.f.chain }).result.verdict, "allow");
  assert.equal(b.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
  copyFileSync(pathB, pathA); // merge the fork back over A
  assert.throws(() => a.budgetState(), /fork detected|rollback/);
});

test("file store: real child processes contend without lost commits; slow holder not stolen", async () => {
  const dir = mkdtempSync(join(tmpdir(), "auto-r3-proc-"));
  const path = join(dir, "ledger.json");
  const autoUrl = new URL("../src/autonomous.ts", import.meta.url).href;
  const childScript = join(dir, "child.mjs");
  writeFileSync(childScript, `
import { FileAutonomousStore } from ${JSON.stringify(autoUrl)};
import { writeFileSync } from "node:fs";
const [path, mode, arg] = process.argv.slice(2);
const store = new FileAutonomousStore(path, { lockTimeoutMs: 20000, staleLockMs: 50 });
if (mode === "inc") {
  for (let i = 0; i < Number(arg); i++) {
    store.transact("k", (stored) => {
      const counter = (stored?.counter ?? 0) + 1;
      return { result: counter, next: { v: 1, counter, state: { counter } } };
    });
  }
} else if (mode === "slow") {
  store.transact("k", (stored) => {
    writeFileSync(arg, "holding");
    const end = Date.now() + 600;
    while (Date.now() < end) { /* slow transaction, lock mtime ages past stale */ }
    const counter = (stored?.counter ?? 0) + 1;
    return { result: counter, next: { v: 1, counter, state: { counter } } };
  });
}
console.log("done");
`);
  const runChild = (mode: string, arg: string) => new Promise<string>((resolve, reject) => {
    const child = spawn(process.execPath, [childScript, path, mode, arg],
      { stdio: ["ignore", "pipe", "pipe"] });
    let out = ""; let err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", reject);
    child.on("close", (code) => code === 0 ? resolve(out) : reject(new Error(err || `exit ${code}`)));
  });
  // Two processes x 15 increments on one file: lock serializes, none lost.
  await Promise.all([runChild("inc", "15"), runChild("inc", "15")]);
  const probe = new FileAutonomousStore(path, {});
  assert.equal(probe.snapshot("k")?.counter, 30);
  // Slow holder (600ms txn, staleLockMs 50): parent must wait, not steal.
  const marker = join(dir, "holding");
  const slow = runChild("slow", marker);
  for (let i = 0; i < 200 && !existsSync(marker); i++)
    await new Promise((r) => setTimeout(r, 10));
  assert.ok(existsSync(marker), "slow child never took the lock");
  const t0 = Date.now();
  const parent = new FileAutonomousStore(path, { lockTimeoutMs: 20000, staleLockMs: 50 });
  const counter = parent.transact("k", (stored) => {
    const next = (stored?.counter ?? 0) + 1;
    return { result: next, next: { v: 1 as const, counter: next,
      state: { counter: next } as never } };
  });
  await slow;
  assert.equal(counter, 32); // slow commit (31) landed first, parent (32) after
  assert.ok(Date.now() - t0 >= 300, "parent did not wait for the live holder");
  assert.equal(probe.snapshot("k")?.counter, 32);
});

/* ---------- 2. Successor inheritance edges ---------- */

test("successor: halted ledger inherits the halt; reset binds to the new envelope", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ anomaly: { velocityMaxAutoActions: 1 } as never }, {}, { store });
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.chain2 }).result.reasonCode,
    "anomaly_halt");
  const haltId = w.gateway.haltId!;
  const { env2, gw } = w.successor();
  assert.equal(gw.halted, true);
  assert.equal(gw.haltId, haltId);
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.reasonCode,
    "anomaly_halt");
  // Reset naming the OLD envelope hash is refused; new hash works.
  assert.equal(gw.resetHalt(signHaltReset(w.f.issuer,
    resetDoc(w, w.envelope.envelopeHash, haltId, "s-old"))).ok, false);
  assert.equal(gw.resetHalt(signHaltReset(w.f.issuer,
    resetDoc(w, env2.envelopeHash, haltId, "s-new"))).ok, true);
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
});

test("successor: revoked child stays revoked; revoked root envelope kills subtree, root recovers", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const delegation = signDelegation(w.f.agent, {
    v: 1, parentEnvelopeHash: w.envelope.envelopeHash, parentAgentId: w.f.agentId,
    childAgentId: w.f.subId, policyHash: w.f.policy.policyHash, epoch: 1,
    actions: ["read"], autoTierCeiling: 0, budgetShareMilli: 5000,
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 600_000, nonce: "d-rev-child" });
  const child = w.gateway.delegate(delegation);
  assert.equal(child.ok, true, child.reason);
  const childHash = child.gateway!.envelope.envelopeHash;
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "agent", w.f.subId, "rev-sub"))).ok, true);
  const { gw } = w.successor();
  // Child agent revocation is NOT cleared by root successor inheritance.
  assert.equal(gw.resumeDelegatedChild(childHash).ok, false);
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");

  const store2 = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store: store2 });
  const child2 = w2.gateway.delegate(signDelegation(w2.f.agent, {
    v: 1, parentEnvelopeHash: w2.envelope.envelopeHash, parentAgentId: w2.f.agentId,
    childAgentId: w2.f.subId, policyHash: w2.f.policy.policyHash, epoch: 1,
    actions: ["read"], autoTierCeiling: 0, budgetShareMilli: 5000,
    issuedAt: w2.clock.t - 1000, expiresAt: w2.clock.t + 600_000, nonce: "d-rev-root" }));
  assert.equal(child2.ok, true, child2.reason);
  assert.equal(w2.gateway.revoke(signRevocation(w2.f.issuer,
    revokeDoc(w2, "envelope", w2.envelope.envelopeHash, "rev-root-env"))).ok, true);
  const succ2 = w2.successor();
  // Root recovers under the higher epoch; the child subtree (bound to
  // the revoked ancestor envelope) stays dead. Fail closed.
  assert.equal(succ2.gw.call(w2.f.read(), { capabilityChain: w2.chain2 }).result.verdict, "allow");
  assert.equal(succ2.gw.resumeDelegatedChild(child2.gateway!.envelope.envelopeHash).ok, false);
});

test("successor: wrong-hash ack, lower epoch, different agent all refused; store untouched", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // -8000
  const counterBefore = w.gateway.ledgerCounter;
  const wideDoc = envelopeDoc(w.f, { epoch: 2,
    budget: { capacityMilli: 200_000, perActionDebitCapMilli: 60_000 } as never });
  const wideEnv = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, wideDoc), w.f.policy);
  const diff = diffAutonomousEnvelope(w.doc, wideDoc);
  assert.ok(diff.widening.length > 0);
  const wrongAck = signAutonomousWideningAck(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, oldPolicyHash: w.f.policy.policyHash,
    newPolicyHash: w.f.policy.policyHash,
    oldEnvelopeHash: "0".repeat(64), newEnvelopeHash: wideEnv.envelopeHash,
    wideningHash: "0".repeat(64), issuedAt: w.clock.t });
  assert.throws(() => new AutonomousGateway(w.f.gate, wideEnv,
    { now: () => w.clock.t, checkerKey: w.f.checker, store, envelopeWideningAck: wrongAck }),
    /widening ack refused/);
  assert.equal(store.snapshot(`auto:${w.f.agentId}`)?.counter, counterBefore);
  // Lower/equal epoch with a different envelope: refused.
  const sameEpoch = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { autoTierCeiling: 1 })), w.f.policy);
  assert.throws(() => new AutonomousGateway(w.f.gate, sameEpoch,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /different envelope\/agent\/epoch/);
  // Different agent, higher epoch: refused.
  const otherAgent = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 3, agentId: w.f.subId })), w.f.policy);
  assert.throws(() => new AutonomousGateway(w.f.gate, otherAgent,
    { now: () => w.clock.t, checkerKey: w.f.checker, store,
      storeKey: `auto:${w.f.agentId}` }), /different envelope\/agent\/epoch/);
  assert.equal(store.snapshot(`auto:${w.f.agentId}`)?.counter, counterBefore);
  // Epoch jump > 1 inherits without top-up.
  const jump = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 5, autoTierCeiling: 1 })), w.f.policy);
  const gwJump = new AutonomousGateway(w.f.gate, jump,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(gwJump.budgetState().availableMilli, 100_000 - 8000);
  assert.equal(gwJump.budgetState().epoch, 5);
});

test("successor: inheritance during refusal suspension keeps the suspension clock", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ anomaly: { refusalMax: 2, refusalWindowMs: 60_000 } as never },
    {}, { store });
  const unknown = () => w.f.pay("100", { tool: "shell" });
  w.gateway.call(unknown(), { capabilityChain: w.chain2 });
  w.gateway.call(unknown(), { capabilityChain: w.chain2 });
  assert.equal(w.gateway.halted, true);
  const { gw } = w.successor();
  assert.equal(gw.halted, true);
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.reasonCode,
    "anomaly_halt");
  w.clock.t += 61_000; // one refusal window passes
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
});

/* ---------- 3. Allowance / ask-first differential ---------- */

test("tier2 override differential: every escalation reason class", () => {
  // (a) evidence_required: never overridden.
  const evWorld = world({}, { evidence: { tier2MaxAgeMs: 300_000, tier3MaxAgeMs: 120_000,
    requiredTier2: ["model"], requiredTier3: ["memory"] } });
  const evR = evWorld.gateway.call(evWorld.exporter("PayeeA"),
    { capabilityChain: evWorld.chain2 });
  assert.equal(evR.result.verdict, "escalate");
  assert.equal(evR.result.reasonCode, "evidence_required");
  assert.equal(evR.result.auto, false);

  // (b) certificate_required, intrinsic Tier 2, everything else covered:
  // the one overridable class.
  const w = world();
  const okR = w.gateway.call(w.exporter("PayeeA"), { capabilityChain: w.chain2 });
  assert.equal(okR.result.reasonCode, "allow_auto_tier2");

  // (c) approval_required (valid cert presented, token missing): the
  // presented certificate is never ignored; no override.
  const p = w.exporter("PayeeA");
  const certR = w.gateway.call(p, { capabilityChain: w.chain2,
    certificate: w.f.certificateFor(p, 2, { chain: w.chain2 }) });
  assert.equal(certR.result.verdict, "escalate");
  assert.equal(certR.result.reasonCode, "approval_required");
  assert.equal(certR.result.auto, false);

  // (d) ask-first state without the explicit signed grant: no override.
  const noGrant = world({ askFirstAutoGranted: false });
  const askR = noGrant.gateway.call(noGrant.f.pay("2000000"),
    { capabilityChain: noGrant.chain2 });
  assert.equal(askR.result.verdict, "escalate");
  assert.equal(askR.result.reasonCode, "tier2_auto_not_covered");
  assert.match(askR.result.reason, /ask-first state/);
  // Same amount WITH the grant auto-allows (signed envelope grant).
  const grant = world({ askFirstAutoGranted: true });
  assert.equal(grant.gateway.call(grant.f.pay("2000000"),
    { capabilityChain: grant.chain2 }).result.reasonCode, "allow_auto_tier2");
  // Intrinsic Tier 2 needs no ask-first grant.
  assert.equal(noGrant.gateway.call(noGrant.exporter("PayeeA"),
    { capabilityChain: noGrant.chain2 }).result.reasonCode, "allow_auto_tier2");

  // (e) rule autoTierCeiling 0 for money: policy says never auto, even
  // with the envelope grant.
  const rules = [
    { action: "read", effects: ["read"], autoTierCeiling: 0 },
    { action: "pay_tool", effects: ["money"], autoTierCeiling: 0,
      maxAmount: "5000000", askFirstAbove: "1000000",
      allowedRecipients: ["PayeeA"], allowedTools: ["paid_api"], allowedMints: ["Mint"],
      periodLimit: "3000000", periodSeconds: 86400 },
    { action: "send_message", effects: ["external_send", "irreversible_person"], autoTierCeiling: 0 },
    { action: "export_data", effects: ["data_release"], autoTierCeiling: 0 },
    { action: "write_doc", effects: ["write_reversible"], autoTierCeiling: 1,
      maxAmount: "500000", askFirstAbove: "100000", allowedRecipients: ["PayeeA"],
      periodLimit: "1000000", periodSeconds: 86400 },
  ] as never;
  const neverAuto = world({}, { rules });
  const naR = neverAuto.gateway.call(neverAuto.f.pay("2000000"),
    { capabilityChain: neverAuto.chain2 });
  assert.equal(naR.result.verdict, "escalate");
  assert.match(naR.result.reason, /autoTierCeiling is 0/);

  // (f) allowance exhausted (period cap): no override past the cap.
  const cap = world();
  assert.equal(cap.gateway.call(cap.f.pay("2000000"),
    { capabilityChain: cap.chain2 }).result.verdict, "allow");
  const capR = cap.gateway.call(cap.f.pay("2000000"), { capabilityChain: cap.chain2 });
  assert.equal(capR.result.verdict, "escalate");
  assert.match(capR.result.reason, /period limit/);

  // (g) capability ceiling 1 / not covering: attenuation stands.
  const att = world();
  const attR = att.gateway.call(att.exporter("PayeeA"), { capabilityChain: att.f.chain });
  assert.equal(attR.result.verdict, "escalate");
  assert.match(attR.result.reason, /tierCeiling 1/);

  // (h) read without capability: gate Tier 2 certificate_required but
  // classifier Tier 0 — not an overridable Tier 2 action.
  const rd = world();
  const rdR = rd.gateway.call(rd.f.read(), {});
  assert.notEqual(rdR.result.verdict, "allow");
  assert.equal(rdR.result.auto, false);

  // (i) presented invalid token: human path stands, never auto.
  const inv = world();
  const ip = inv.f.pay("2000000");
  const invR = inv.gateway.call(ip, { capabilityChain: inv.chain2,
    certificate: inv.f.certificateFor(ip, 2, { chain: inv.chain2 }),
    approvalToken: inv.f.tokenFor(inv.f.pay("100"), 2, { chain: inv.chain2 }) });
  assert.notEqual(invR.result.verdict, "allow");
  assert.equal(invR.result.auto, false);
});

/* ---------- 4. Sim-vs-real differential fuzz ---------- */

test("simulation differential fuzz: projected verdicts match real, exhaustion index exact", () => {
  for (const seed of [7, 1234, 99991]) {
    let state = seed;
    const rnd = () => { // mulberry-ish, deterministic
      state = (state * 1103515245 + 12345) % 2147483648;
      return state / 2147483648;
    };
    const w = world({
      budget: { capacityMilli: 60_000, perActionDebitCapMilli: 60_000,
        refillMilliPerSecond: 0 } as never,
      anomaly: { velocityMaxAutoActions: 1000, refusalMax: 1000,
        churnMaxNewRecipients: 1000, spikeMinAmount: "999000000" } as never,
    });
    const amounts = ["100000", "500000", "900000", "1500000", "2000000", "4500000"];
    const items: { proposal: Proposal; presented: object }[] = [];
    let prev: { proposal: Proposal; presented: object } | null = null;
    for (let i = 0; i < 60; i++) {
      const roll = rnd();
      let proposal: Proposal;
      let chain = rnd() < 0.6 ? w.chain2 : w.f.chain;
      if (roll < 0.45) {
        proposal = w.f.pay(amounts[Math.floor(rnd() * amounts.length)],
          rnd() < 0.15 ? { recipient: "BlockedPayee" } : {});
      } else if (roll < 0.6) {
        proposal = w.f.read(); chain = w.chain2;
      } else if (roll < 0.8) {
        proposal = w.exporter(rnd() < 0.5 ? "PayeeA" : `R${Math.floor(rnd() * 5)}`);
      } else if (roll < 0.88) {
        proposal = w.messenger();
      } else if (roll < 0.94) {
        proposal = w.f.pay("100", { tool: "shell" });
      } else if (prev) {
        items.push(prev); continue; // replay
      } else {
        proposal = w.f.read(); chain = w.chain2;
      }
      const presented = { capabilityChain: chain,
        presenterProof: w.f.proofFor(proposal, w.f.agent, chain) };
      prev = { proposal, presented };
      items.push(prev);
    }
    const sim = w.gateway.simulate(items.map((it) => ({
      proposal: it.proposal, presented: it.presented as never, at: w.clock.t })));
    assert.equal(sim.stateHashBefore, sim.stateHashAfter);
    let firstBudgetExhausted: number | null = null;
    for (let i = 0; i < items.length; i++) {
      const real = w.gateway.evaluate(items[i].proposal, items[i].presented as never);
      const proj = sim.results[i];
      const ctx = `seed ${seed} item ${i} ${items[i].proposal.action} ` +
        `proj=${proj.verdict}/${proj.reasonCode} real=${real.verdict}/${real.reasonCode} ` +
        `divergence=${proj.divergence}`;
      if (real.reasonCode === "budget_exhausted" && firstBudgetExhausted === null)
        firstBudgetExhausted = i;
      assert.equal(real.verdict, proj.verdict, ctx);
      assert.equal(real.tier, proj.tier, ctx);
      assert.equal(real.debitMilli, proj.debitMilli, ctx);
      assert.equal(real.budgetAvailableMilli, proj.projectedAvailableMilli, ctx);
      const projCode = proj.reasonCode === "allow_auto_projected" ? "allow_auto" : proj.reasonCode;
      assert.equal(real.reasonCode, projCode, ctx);
    }
    assert.equal(sim.budgetExhaustionIndex, firstBudgetExhausted,
      `seed ${seed} exhaustion index`);
    assert.equal(sim.projectedAvailableMilli, w.gateway.budgetState().availableMilli);
  }
});

/* ---------- 5. Resume chains, reset persistence, verifier, clock ---------- */

test("resume grandchild chain after restart; grandchild spends from its share", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const child = w.gateway.delegate(signDelegation(w.f.agent, {
    v: 1, parentEnvelopeHash: w.envelope.envelopeHash, parentAgentId: w.f.agentId,
    childAgentId: w.f.subId, policyHash: w.f.policy.policyHash, epoch: 1,
    actions: ["read", "pay_tool"], autoTierCeiling: 1, budgetShareMilli: 40_000,
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 600_000, nonce: "gc-child" }));
  assert.equal(child.ok, true, child.reason);
  const grand = child.gateway!.delegate(signDelegation(w.f.sub, {
    v: 1, parentEnvelopeHash: child.gateway!.envelope.envelopeHash,
    parentAgentId: w.f.subId, childAgentId: w.f.agentId,
    policyHash: w.f.policy.policyHash, epoch: 1,
    actions: ["read", "pay_tool"], autoTierCeiling: 1, budgetShareMilli: 15_000,
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 600_000, nonce: "gc-grand" }));
  assert.equal(grand.ok, true, grand.reason);
  const childHash = child.gateway!.envelope.envelopeHash;
  const grandHash = grand.gateway!.envelope.envelopeHash;
  // Restart root from the store, resume child, resume grandchild via child.
  const root2 = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  const child2 = root2.resumeDelegatedChild(childHash);
  assert.equal(child2.ok, true, child2.reason);
  const grand2 = child2.gateway!.resumeDelegatedChild(grandHash);
  assert.equal(grand2.ok, true, grand2.reason);
  assert.equal(grand2.gateway!.budgetState().childShareRemainingMilli, 15_000);
  const spend = grand2.gateway!.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(spend.result.verdict, "allow", spend.result.reason); // debit 8000
  assert.equal(grand2.gateway!.budgetState().childShareRemainingMilli, 7000);
  assert.equal(root2.budgetState().availableMilli, 100_000 - 8000);
  assert.equal(root2.budgetState().reservedMilli, 40_000 - 8000);
  // Delegate after resume still attenuates from the resumed share.
  const again = child2.gateway!.delegate(signDelegation(w.f.sub, {
    v: 1, parentEnvelopeHash: childHash, parentAgentId: w.f.subId,
    childAgentId: w.f.agentId, policyHash: w.f.policy.policyHash, epoch: 1,
    actions: ["read"], autoTierCeiling: 0, budgetShareMilli: 999_000,
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 600_000, nonce: "gc-too-big" }));
  assert.equal(again.ok, false);
});

test("halt reset rate limit (3/hour) survives restart", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ anomaly: { velocityMaxAutoActions: 1 } as never,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 0 } as never }, {}, { store });
  let gw = w.gateway;
  for (let round = 0; round < 3; round++) {
    assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
    assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.reasonCode,
      "anomaly_halt");
    assert.equal(gw.resetHalt(signHaltReset(w.f.issuer,
      resetDoc(w, w.envelope.envelopeHash, gw.haltId!, `rr-${round}`))).ok, true);
  }
  // Restart: resetTimes persisted, 4th reset inside the hour refused.
  gw = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.verdict, "allow");
  assert.equal(gw.call(w.f.read(), { capabilityChain: w.chain2 }).result.reasonCode,
    "anomaly_halt");
  const refused = gw.resetHalt(signHaltReset(w.f.issuer,
    resetDoc(w, w.envelope.envelopeHash, gw.haltId!, "rr-4th")));
  assert.equal(refused.ok, false);
  assert.match(refused.reason, /rate limit/);
  // After the logical hour, reset works again.
  w.clock.t += 3600_000; // exactly one hour; also exactly the skew bound
  assert.equal(gw.resetHalt(signHaltReset(w.f.issuer, {
    ...resetDoc(w, w.envelope.envelopeHash, gw.haltId!, "rr-later"),
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 300_000 })).ok, true);
});

test("verifier: install-segment refill remainder recomputes exactly", () => {
  const w = world({ budget: { capacityMilli: 100_000, refillMilliPerSecond: 333,
    perActionDebitCapMilli: 60_000 } as never });
  const spend = () => w.gateway.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  assert.equal(spend().result.verdict, "allow");
  w.clock.t += 1500; assert.equal(spend().result.verdict, "allow");
  // Admin receipt between refills (revoke an unused capability).
  w.clock.t += 1500;
  assert.equal(w.gateway.revoke(signRevocation(w.f.issuer,
    revokeDoc(w, "capability", "cap-unused", "v-revoke"))).ok, true);
  w.clock.t += 1500; assert.equal(spend().result.verdict, "allow");
  // Install a narrowing successor (new segment), then keep spending at
  // remainder-carrying intervals.
  const epoch2 = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 1,
      budget: { capacityMilli: 100_000, refillMilliPerSecond: 333,
        perActionDebitCapMilli: 60_000 } as never })), w.f.policy);
  w.clock.t += 700;
  assert.equal(w.gateway.installEnvelope(epoch2).ok, true);
  w.clock.t += 1500; assert.equal(spend().result.verdict, "allow");
  w.clock.t += 700; assert.equal(spend().result.verdict, "allow");
  w.clock.t += 2900; assert.equal(spend().result.verdict, "allow");
  const check = verifyAutonomousReceipts(w.gateway.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 333,
      initialAvailableMilli: 100_000 } });
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.finalBudgetAvailableMilli, w.gateway.budgetState().availableMilli);
});

test("recoverClock far future: budget capped, envelope/children/token expire, halt stands", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 100 } as never });
  const child = w.gateway.delegate(signDelegation(w.f.agent, {
    v: 1, parentEnvelopeHash: w.envelope.envelopeHash, parentAgentId: w.f.agentId,
    childAgentId: w.f.subId, policyHash: w.f.policy.policyHash, epoch: 1,
    actions: ["read"], autoTierCeiling: 0, budgetShareMilli: 5000,
    issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 600_000, nonce: "rc-child" }));
  assert.equal(child.ok, true, child.reason);
  const allow = w.gateway.evaluate(w.f.pay("500000"), { capabilityChain: w.f.chain });
  assert.equal(allow.verdict, "allow");
  const target = NOW + 7200_000; // 1h past envelope expiry
  const rec = w.gateway.recoverClock(signClockRecovery(w.f.issuer, {
    v: 1, issuer: w.f.issuer.name, policyHash: w.f.policy.policyHash,
    envelopeHash: w.envelope.envelopeHash, targetMs: target, nonce: "rc-far",
    issuedAt: NOW, expiresAt: NOW + 10_800_000 }));
  assert.equal(rec.ok, true, rec.reason);
  assert.equal(w.gateway.budgetState().availableMilli, 100_000); // capped, never beyond
  assert.equal(w.gateway.call(w.f.read(), { capabilityChain: w.chain2 }).result.reasonCode,
    "envelope_expired");
  assert.equal(w.gateway.resumeDelegatedChild(
    child.gateway!.envelope.envelopeHash).ok, false);
  assert.equal(w.gateway.execute(allow.executionToken,
    w.f.pay("500000", { callId: allow.receipt.callId! })).ok, false);
  // Recovery during a velocity halt does not clear the halt.
  const w2 = world({ anomaly: { velocityMaxAutoActions: 1 } as never });
  w2.gateway.call(w2.f.read(), { capabilityChain: w2.chain2 });
  w2.gateway.call(w2.f.read(), { capabilityChain: w2.chain2 });
  assert.equal(w2.gateway.halted, true);
  const rec2 = w2.gateway.recoverClock(signClockRecovery(w2.f.issuer, {
    v: 1, issuer: w2.f.issuer.name, policyHash: w2.f.policy.policyHash,
    envelopeHash: w2.envelope.envelopeHash, targetMs: EVAL + 600_000, nonce: "rc-halt",
    issuedAt: NOW, expiresAt: NOW + 3600_000 }));
  assert.equal(rec2.ok, true, rec2.reason);
  assert.equal(w2.gateway.halted, true);
  assert.equal(w2.gateway.call(w2.f.read(), { capabilityChain: w2.chain2 }).result.reasonCode,
    "anomaly_halt");
});

/* ---------- 6. Pruning ---------- */

test("pruning: receipts prune only below anchor pin; verifier validates from checkpoint", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ budget: { refillMilliPerSecond: 0 } as never }, {}, { store });
  const p1 = w.f.pay("500000");
  assert.equal(w.gateway.call(p1, { capabilityChain: w.f.chain }).result.verdict, "allow");
  for (let i = 0; i < 4; i++)
    w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const pin = w.gateway.makeAnchor();
  assert.equal(pin.doc.receiptCount, 5);
  // Forged pin (tampered count) refused.
  const forged = { ...pin, doc: { ...pin.doc, receiptCount: 99 } };
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(forged as never).ok, false);
  const pruned = w.gateway.pruneReceiptsBelowAnchor(pin);
  assert.equal(pruned.ok, true, pruned.reason);
  assert.equal(pruned.pruned, 5);
  assert.equal(w.gateway.receipts.length, 0);
  assert.equal(w.gateway.totalReceiptCount, 5);
  assert.equal(w.gateway.receiptCheckpoint.headHash, pin.doc.headHash);
  // Pruned callId still replay-refuses: burns are never pruned.
  assert.equal(w.gateway.call(p1, { capabilityChain: w.f.chain }).result.reasonCode,
    "call_replay");
  // New receipts chain from the checkpoint; verifier + pin validate.
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const retained = w.gateway.receipts;
  assert.equal(retained[retained.length - 1].seq, w.gateway.totalReceiptCount - 1);
  const check = verifyAutonomousReceipts(retained, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex,
    checkpoint: w.gateway.receiptCheckpoint, anchorPin: pin,
    now: w.clock.t, maxAgeMs: 3600_000,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 0,
      initialAvailableMilli: 100_000 } });
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.receiptCount, w.gateway.totalReceiptCount);
  assert.ok(check.totalDebitMilli > 8000);
  // Tampering with a retained receipt is detected from the checkpoint.
  const tampered = retained.map((r, i) =>
    i === 0 ? { ...r, verdict: "allow", debitMilli: 0 } : r);
  assert.equal(verifyAutonomousReceipts(tampered, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex,
    checkpoint: w.gateway.receiptCheckpoint }).ok, false);
  // Anchor after pruning verifies against retained + checkpoint.
  const pin2 = w.gateway.makeAnchor();
  assert.equal(verifyAnchorPin(pin2, w.gateway.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, now: w.clock.t,
    maxAgeMs: 3600_000, checkpoint: w.gateway.receiptCheckpoint }).ok, true);
  // Truncation below the new pin is detected.
  assert.equal(verifyAnchorPin(pin2, [], {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, now: w.clock.t,
    maxAgeMs: 3600_000, checkpoint: w.gateway.receiptCheckpoint }).ok, false);
  // Checkpoint survives restart.
  const gw2 = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(gw2.totalReceiptCount, w.gateway.totalReceiptCount);
  assert.equal(gw2.receiptCheckpoint.receiptCount, 5);
  assert.equal(gw2.call(p1, { capabilityChain: w.f.chain }).result.reasonCode, "call_replay");
});

test("pruning: window arrays and spend events bounded by 7d retention horizon (pass 2)", () => {
  const store = new InMemoryAutonomousStore();
  const rules = [
    { action: "read", effects: ["read"], autoTierCeiling: 0 },
    { action: "pay_tool", effects: ["money"], autoTierCeiling: 1,
      maxAmount: "5000000", askFirstAbove: "1000000",
      allowedRecipients: ["PayeeA"], allowedTools: ["paid_api"], allowedMints: ["Mint"],
      periodLimit: "3000000", periodSeconds: 60 },
    { action: "send_message", effects: ["external_send", "irreversible_person"], autoTierCeiling: 0 },
    { action: "export_data", effects: ["data_release"], autoTierCeiling: 0 },
    { action: "write_doc", effects: ["write_reversible"], autoTierCeiling: 1,
      maxAmount: "500000", askFirstAbove: "100000", allowedRecipients: ["PayeeA"],
      periodLimit: "1000000", periodSeconds: 60 },
  ] as never;
  const w = world({ maxClockSkewMs: 8 * 86_400_000 }, { rules }, { store });
  for (let i = 0; i < 5; i++)
    w.gateway.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  const snap1 = store.snapshot(`auto:${w.f.agentId}`)!;
  assert.equal(snap1.state.spendEvents.length, 5);
  assert.equal(snap1.state.autoAllowTimes.length, 5);
  w.clock.t += 61_000; // past period + velocity windows, inside retention
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const snap2 = store.snapshot(`auto:${w.f.agentId}`)!;
  // Pass 2: history retained to the 7d horizon so successor narrowing
  // by window/period lengthening still counts it.
  assert.equal(snap2.state.spendEvents.length, 6);
  assert.equal(snap2.state.autoAllowTimes.length, 6);
  w.clock.t += 7 * 86_400_000; // past the retention horizon
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const snap3 = store.snapshot(`auto:${w.f.agentId}`)!;
  assert.equal(snap3.state.spendEvents.length, 0);
  assert.equal(snap3.state.autoAllowTimes.length, 0);
  // Burns retained (replay fence), by design.
  assert.equal(snap3.state.burnedCalls.length, 6);
});

/* ---------- 7. Demo ---------- */

test("cli demo: autonomous mode end to end, exit 0", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const run = spawnSync(process.execPath, ["src/cli.ts"], { cwd: root, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  for (const needle of ["autonomous: human signs once", "dry-run simulate",
    "auto tier1", "auto tier2", "tier3 escalates to named human",
    "anomaly halt", "signed reset", "no Neuron affiliation"])
    assert.ok(run.stdout.includes(needle), `demo missing: ${needle}\n${run.stdout}`);
});
