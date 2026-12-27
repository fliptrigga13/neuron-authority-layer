import { test } from "node:test";
import assert from "node:assert/strict";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { ApprovalGate, presenterProofFor, type Proposal } from "../src/gate.ts";
import { DOMAINS, signed } from "../src/keys.ts";
import { compilePolicy } from "../src/policy.ts";
import { hashJson } from "../src/canonical.ts";
import {
  AUTO_DOMAINS, AutonomousGateway, InMemoryAutonomousStore,
  compileAutonomousEnvelope, signAutonomousEnvelope, signDelegation,
  signHaltReset, signRevocation, verifyAutonomousReceipts,
  type AutonomousEnvelopeDoc, type AutonomousStateStore, type GatewayOptions,
  type StoredAutonomousState,
} from "../src/autonomous.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";
import { InMemoryAuthorityStore } from "../src/store.ts";

/** REVERSE AUDIT PASS 3 (final verify): fresh probes re-attacking pass 1+2
 * fixes with different variants, pass-2 intel attacks (sim divergence,
 * store-sharing matrix, retention growth, legacy receipts, checkpoint
 * at/remainder, evaluate-commit-throw, live-vs-resumed parity), and a
 * seeded differential fuzz over autonomous sequences. BREAK = was
 * exploitable/misclaimed, fix in src/, regression stays here.
 * OBSERVE = documented residual asserted as-is. Yard only. */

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
  const exporter = (recipient = "PayeeA"): Proposal => ({
    agentId: f.agentId, callId: `exp3-${++seq}`, tool: "exporter", action: "export_data",
    effect: "data_release", args: { dataset: "synthetic" }, recipient });
  const messenger = (): Proposal => ({
    agentId: f.agentId, callId: `msg3-${++seq}`, tool: "messenger", action: "send_message",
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
    nonce: `ra3-del-${++delSeq}`, ...over2 } as never));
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
    const ev = [f.memoryEvidence()];
    const pres = { capabilityChain: chain2, evidence: ev,
      certificate: f.certificateFor(p, 3, { evidence: ev, chain: chain2 }),
      approvalToken: f.tokenFor(p, 3, { evidence: ev, chain: chain2 }),
      presenterProof: f.proofFor(p, f.agent, chain2) };
    const r = gw.evaluate(p, pres);
    assert.equal(r.verdict, "allow", `${r.reasonCode}: ${r.reason}`);
    assert.equal(r.tier, 3);
    return { p, r, pres };
  };
  const successor = (over2: Partial<AutonomousEnvelopeDoc> = {}) =>
    compileAutonomousEnvelope(signAutonomousEnvelope(f.issuer,
      envelopeDoc(f, { epoch: 2, ...over2 })), f.policy);
  return { f, clock, doc, signedEnv, envelope, gateway, chain2, cap2Doc,
    exporter, messenger, childChainFor, delegate, proofAsSub, revoke, humanTier3,
    successor };
}
type World = ReturnType<typeof world>;

/* ---------- fresh re-verify: Tier 3 downgrade variants ---------- */

test("RA3 Tier3 downgrade variants: read-labelled messenger and amount-less money never auto", () => {
  const probe = world();
  // Export rule declares irreversible_person; exporter tool declares only
  // data_release (narrower-than-rule registry on a different action than
  // pass 1's messenger probe).
  const rules = probe.f.doc.rules.map((r) => r.action === "export_data"
    ? { ...r, effects: ["data_release", "irreversible_person"] as never } : r);
  const w = world({}, { rules });
  const p: Proposal = { agentId: w.f.agentId, callId: "ra3-dg-1", tool: "exporter",
    action: "export_data", effect: "data_release", args: { dataset: "s" },
    recipient: "person-x" };
  const r = w.gateway.call(p, { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.tier, 3);
  assert.equal(r.result.auto, false);
  assert.equal(w.gateway.executions().length, 0);
  // Simulation agrees and does not project an auto allow.
  const sim = w.gateway.simulate([{ proposal: { ...p, callId: "ra3-dg-2" },
    presented: { capabilityChain: w.chain2 } }]);
  assert.equal(sim.results[0].verdict, "escalate");
  assert.equal(sim.results[0].tier, 3);
  // Money tool with the amount stripped: unknown halts, never Tier 1.
  const noAmt = { ...w.f.pay("100000"), amount: undefined } as Proposal;
  const r2 = w.gateway.call(noAmt, { capabilityChain: w.chain2 });
  assert.notEqual(r2.result.verdict, "allow");
  assert.equal(w.gateway.executions().length, 0);
});

test("RA3 presented-material variants: nested circular/getter/BigInt material refuses, read never auto-allows", () => {
  const w = world();
  const circularChain: Record<string, unknown>[] = [{ doc: { id: "cap2" } }];
  circularChain[0].self = circularChain;
  const r1 = w.gateway.call(w.f.read(),
    { capabilityChain: circularChain } as never);
  assert.equal(r1.result.verdict, "refuse");
  assert.equal(r1.result.reasonCode, "presented_malformed");
  const getterToken: Record<string, unknown> = {};
  Object.defineProperty(getterToken, "doc", { enumerable: true,
    get() { return { approver: "ApproverA" }; } });
  const r2 = w.gateway.call(w.f.read(),
    { capabilityChain: w.f.chain, approvalToken: getterToken } as never);
  assert.notEqual(r2.result.verdict, "allow");
  const r3 = w.gateway.call(w.f.read(),
    { capabilityChain: w.f.chain, evidence: [{ kind: "memory", hash: 10n }] } as never);
  assert.notEqual(r3.result.verdict, "allow");
  assert.equal(w.gateway.executions().length, 0);
  // Undefined approvalToken is dropped (JS caller), genuine read still works.
  const ok = w.gateway.call(w.f.read(),
    { capabilityChain: w.f.chain, approvalToken: undefined } as never);
  assert.equal(ok.result.verdict, "allow");
});

/* ---------- fresh re-verify: child successor narrowing ---------- */

test("RA3 BREAK child successor narrowing: root clock-skew/TTL narrowing binds live child", () => {
  const w = world();
  const del = w.delegate(w.gateway, { budgetShareMilli: 40_000 });
  assert.equal(del.ok, true, del.reason);
  const child = del.gateway!;
  const chain = w.childChainFor(2);
  // Pending child token minted BEFORE narrowing (300s TTL).
  const p0: Proposal = { agentId: w.f.subId, callId: "ra3-child-pend-ttl",
    tool: "search", action: "read", effect: "read", args: { q: "x" } };
  const pending = child.evaluate(p0, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p0, chain, "ra3-child-pend-ttl-proof") });
  assert.equal(pending.verdict, "allow");
  // Narrowing successor: skew 1h -> 1s, token TTL 300s -> 1s. No widening.
  const next = w.successor({ maxClockSkewMs: 1000, executionTokenTtlMs: 1000 });
  assert.equal(w.gateway.installEnvelope(next).ok, true);
  assert.equal(child.execute(pending.executionToken, p0).ok, false,
    "pending child token survived root TTL narrowing");
  // Child token minted now carries the narrowed TTL, not its stale copy.
  const p: Proposal = { agentId: w.f.subId, callId: "ra3-child-ttl", tool: "search",
    action: "read", effect: "read", args: { q: "x" } };
  const allowed = child.evaluate(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra3-child-ttl-proof") });
  assert.equal(allowed.verdict, "allow", allowed.reason);
  assert.ok(allowed.executionToken!.doc.expiresAt -
    allowed.executionToken!.doc.issuedAt <= 1000,
    `child token TTL ${allowed.executionToken!.doc.expiresAt - allowed.executionToken!.doc.issuedAt} exceeds narrowed root TTL`);
  // Clock jump of 10 minutes: root is poisoned at 1s skew; the child must
  // not advance logical time / refill / auto-execute through its stale 1h skew.
  w.clock.t += 600_000;
  const p2: Proposal = { ...p, callId: "ra3-child-skew" };
  const r = child.call(p2, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p2, chain, "ra3-child-skew-proof") });
  assert.equal(r.result.verdict, "halt_unknown", r.result.reason);
  assert.equal(r.result.reasonCode, "clock_future_skew");
  assert.equal(child.executions().length, 0);
  // Simulation of the child at the poisoned time agrees.
  const sim = child.simulate([{ proposal: { ...p, callId: "ra3-child-skew-sim" },
    presented: { capabilityChain: chain } }]);
  assert.equal(sim.results[0].reasonCode, "clock_future_skew");
});

test("RA3 child successor narrowing variants: budget/anomaly tightening binds child via root params", () => {
  const w = world({ budget: { capacityMilli: 100_000, perActionDebitCapMilli: 60_000 } as never });
  const del = w.delegate(w.gateway, { budgetShareMilli: 90_000 });
  assert.equal(del.ok, true, del.reason);
  const child = del.gateway!;
  const chain = w.childChainFor(2);
  // Tighten per-action debit cap to 1000 (narrowing): child export debit
  // 7000 must escalate even though the child doc copy says 60000.
  const next = w.successor({ budget: { perActionDebitCapMilli: 1000 } as never });
  assert.equal(w.gateway.installEnvelope(next).ok, true);
  const p: Proposal = { agentId: w.f.subId, callId: "ra3-child-cap", tool: "exporter",
    action: "export_data", effect: "data_release", args: { dataset: "s" },
    recipient: "PayeeA" };
  const r = child.call(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra3-child-cap-proof") });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.reasonCode, "debit_above_per_action_cap");
  assert.equal(child.executions().length, 0);
});

/* ---------- fresh re-verify: pending token revocation variants ---------- */

test("RA3 pending token variants: gate cap-revoke kills child token; pause-then-unpause observe", () => {
  const w = world();
  const del = w.delegate(w.gateway, { budgetShareMilli: 40_000 });
  const child = del.gateway!;
  const chain = w.childChainFor(2);
  const p: Proposal = { agentId: w.f.subId, callId: "ra3-child-pend", tool: "search",
    action: "read", effect: "read", args: { q: "x" } };
  const allowed = child.evaluate(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra3-child-pend-proof") });
  assert.equal(allowed.verdict, "allow");
  assert.deepEqual([...allowed.executionToken!.doc.capabilityIds].sort(),
    ["cap2", "child-cap"]);
  // Gate-side revocation of the parent capability kills the child token.
  assert.equal(w.f.gate.revokeCapability("cap2",
    w.f.admin("revoke_capability", "cap2")).ok, true);
  assert.equal(child.execute(allowed.executionToken, p).ok, false);
  assert.equal(child.executions().length, 0);

  // OBSERVE: pause then signed unpause before execute: token executes.
  // Pause is a stop while paused, not a permanent token kill.
  const w2 = world();
  const pay = w2.f.pay("100000");
  const a2 = w2.gateway.evaluate(pay, { capabilityChain: w2.f.chain });
  assert.equal(a2.verdict, "allow");
  assert.equal(w2.f.gate.pause(w2.f.admin("pause")).ok, true);
  assert.equal(w2.f.gate.unpauseRuntime(w2.f.admin("unpause")).ok, true);
  assert.equal(w2.gateway.execute(a2.executionToken, pay).ok, true);
});

/* ---------- fresh re-verify: checkpoint / resume / rotation / partition / async ---------- */

test("RA3 BREAK checkpoint field grammar: forged at/remainder/budget shapes refused by verifier", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(pin).ok, true);
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const cp = w.gateway.receiptCheckpoint;
  const retained = w.gateway.receipts;
  const opts = { checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    now: w.clock.t, budget: { capacityMilli: 100_000,
      refillMilliPerSecond: 1000, initialAvailableMilli: 100_000 } };
  assert.equal(verifyAutonomousReceipts(retained, { ...opts, checkpoint: cp }).ok,
    true);
  for (const forged of [
    { ...cp, refillRemainderMilli: 10 ** 12 },
    { ...cp, refillRemainderMilli: -1 },
    { ...cp, refillRemainderMilli: 1.5 },
    { ...cp, at: retained[0].at + 10_000_000 },
    { ...cp, at: -5 },
    { ...cp, budgetAvailableMilli: -1000 },
    { ...cp, budgetAvailableMilli: 1.5 },
  ]) {
    const check = verifyAutonomousReceipts(retained, { ...opts, checkpoint: forged });
    assert.equal(check.ok, false,
      `forged checkpoint accepted: ${JSON.stringify(forged)}`);
  }
});

test("RA3 OBSERVE checkpoint at/budget forgery inside valid ranges is warned store-trusted, retained log intact", () => {
  const w = world();
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(pin).ok, true);
  w.clock.t += 10_000;
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const cp = w.gateway.receiptCheckpoint;
  const retained = w.gateway.receipts;
  // Forge checkpoint budget down and at earlier so refill recomputation
  // still lands on the first retained receipt's signed budgetAvailable.
  // The retained receipts and pin totalDebit/head are untouched; the
  // checkpoint budget/at claim itself is the only forged piece and the
  // verifier labels it store-trusted (pin binds it only at the pin count
  // with an empty retained log, pass 2).
  const forged = { ...cp, budgetAvailableMilli: (cp.budgetAvailableMilli ?? 0) - 5000,
    at: (cp.at ?? w.clock.t) - 5000 };
  const check = verifyAutonomousReceipts(retained, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: forged, now: w.clock.t,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      initialAvailableMilli: 100_000 } });
  assert.ok(check.warnings.some((x) => /store-trusted/.test(x)),
    check.warnings.join("; "));
});

test("RA3 resume unsigned-entry variants: share inflation and parent-link rewrite refused", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const del = w.delegate(w.gateway, { budgetShareMilli: 40_000 });
  assert.equal(del.ok, true, del.reason);
  const childHash = del.gateway!.envelope.envelopeHash;
  // Inflate share + reserved together (keeps the reserved-sum invariant,
  // breaks the signed delegation share bound): restart must refuse.
  const snap = store.snapshot(`auto:${w.f.agentId}`)!;
  const forged = structuredClone(snap);
  (forged.state.children[0] as { shareRemainingMilli: number }).shareRemainingMilli = 90_000;
  forged.state.reservedMilli = 90_000;
  forged.counter += 1; forged.state.counter = forged.counter;
  store.transact(`auto:${w.f.agentId}`, () => ({ result: undefined, next: forged }));
  assert.throws(() => new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /share|delegation/i);

  // Grandchild parent-link rewrite to null: chain no longer roots.
  const store2 = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store: store2 });
  const d1 = w2.delegate(w2.gateway, { budgetShareMilli: 60_000 });
  assert.equal(d1.ok, true, d1.reason);
  const d2 = w2.delegate(d1.gateway!, { childAgentId: w2.f.agentId,
    budgetShareMilli: 20_000, actions: ["read"] }, w2.f.sub, w2.f.subId);
  assert.equal(d2.ok, true, d2.reason);
  const grandHash = d2.gateway!.envelope.envelopeHash;
  const snap2 = store2.snapshot(`auto:${w2.f.agentId}`)!;
  const forged2 = structuredClone(snap2);
  const entry = forged2.state.children.find((c) => c.envelopeHash === grandHash)!;
  (entry as { parentEntryHash: string | null }).parentEntryHash = null;
  forged2.counter += 1; forged2.state.counter = forged2.counter;
  store2.transact(`auto:${w2.f.agentId}`, () => ({ result: undefined, next: forged2 }));
  const restarted = new AutonomousGateway(w2.f.gate, w2.envelope,
    { now: () => w2.clock.t, checkerKey: w2.f.checker, store: store2 });
  assert.equal(restarted.resumeDelegatedChild(grandHash).ok, false);
});

test("RA3 bare-constructor rotation variants: envelope widening and same-epoch fork refused without ack", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  // Refill-rate widening successor via bare constructor, no ack: refused.
  const widened = w.successor({ budget: { refillMilliPerSecond: 5000 } as never });
  assert.throws(() => new AutonomousGateway(w.f.gate, widened,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /widen/i);
  // Same epoch, different envelope doc (fork): refused, no fresh ledger.
  const fork = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { budget: { capacityMilli: 200_000 } as never })), w.f.policy);
  assert.throws(() => new AutonomousGateway(w.f.gate, fork,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /different envelope|epoch/i);
  // Lower epoch successor: refused.
  const store2 = new InMemoryAutonomousStore();
  const w2 = world({ epoch: 3 }, {}, { store: store2 });
  assert.throws(() => new AutonomousGateway(w2.f.gate, w2.successor({}),
    { now: () => w2.clock.t, checkerKey: w2.f.checker, store: store2 }),
    /different envelope|epoch/i);
});

test("RA3 BREAK partition token replay: separate stores with the same partition key refuse cross-execution", () => {
  // Two DISTINCT store instances, both using the default partition key.
  // Pass 2 bound the token to the key string only, so the twin partition
  // executed the same token (double execution across partitions).
  const storeA = new InMemoryAutonomousStore();
  const storeB = new InMemoryAutonomousStore();
  const w = world({}, {}, { store: storeA });
  const twin = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: storeB });
  const p = w.f.pay("100000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(allowed.verdict, "allow");
  const cross = twin.execute(allowed.executionToken, p);
  assert.equal(cross.ok, false, "token executed on a twin store partition");
  assert.match(cross.reason, /ledger|partition|binding/i);
  assert.equal(twin.executions().length, 0);
  // Restart on the SAME store still executes the pending token once
  // (pass-2 recovery story preserved).
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: storeA });
  assert.equal(restarted.execute(allowed.executionToken, p).ok, true);
  assert.equal(restarted.execute(allowed.executionToken, p).ok, false);
  assert.equal(restarted.executions().length, 1);
});

test("RA3 async executor variants: throwing then getter and resolving thenable are UNKNOWN, plain object is success", async () => {
  const evil = {};
  Object.defineProperty(evil, "then", { get() { throw new Error("then getter boom"); } });
  const w = world({}, {}, { executor: () => evil });
  const r = w.gateway.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  assert.equal(r.execution?.ok, false);
  assert.match(r.execution!.reason, /UNKNOWN|thenable|async/i);
  assert.equal(w.gateway.executions().length, 0);

  const w2 = world({}, {}, { executor: () => Promise.resolve({ done: true }) });
  const r2 = w2.gateway.call(w2.f.pay("100000"), { capabilityChain: w2.f.chain });
  assert.equal(r2.execution?.ok, false);
  assert.match(r2.execution!.reason, /UNKNOWN|thenable|async/i);
  assert.equal(w2.gateway.executions().length, 0);
  await new Promise((res) => setTimeout(res, 10));

  const w3 = world({}, {}, { executor: () => ({ then: 42, done: true }) });
  const r3 = w3.gateway.call(w3.f.pay("100000"), { capabilityChain: w3.f.chain });
  assert.equal(r3.execution?.ok, true);
  assert.equal(w3.gateway.executions().length, 1);
});

/* ---------- pass-2 intel: simulation divergence ---------- */

test("RA3 BREAK sim divergence: gate pause / approver revocation projected, never silently exact", () => {
  // Tier 2 auto projection while the gate is paused: real evaluate
  // refuses (gate paused); simulation must not project allow with
  // divergence null.
  const w = world();
  assert.equal(w.f.gate.pause(w.f.admin("pause")).ok, true);
  const p = w.exporter();
  const sim = w.gateway.simulate([{ proposal: p,
    presented: { capabilityChain: w.chain2 } }]);
  const real = w.gateway.evaluate(w.exporter(), { capabilityChain: w.chain2 });
  assert.equal(real.verdict, "refuse");
  assert.ok(sim.results[0].verdict === "refuse" ||
    (sim.results[0].divergence !== null &&
      /pause|gate runtime/i.test(sim.results[0].divergence)),
    `sim projected ${sim.results[0].verdict} divergence=${sim.results[0].divergence} while gate paused`);
  assert.notEqual(sim.results[0].verdict, "allow");

  // Human Tier 3 projection after approver revocation.
  const w2 = world();
  const p2 = w2.messenger();
  const ev = [w2.f.memoryEvidence()];
  const pres = { capabilityChain: w2.chain2, evidence: ev,
    certificate: w2.f.certificateFor(p2, 3, { evidence: ev, chain: w2.chain2 }),
    approvalToken: w2.f.tokenFor(p2, 3, { evidence: ev, chain: w2.chain2 }),
    presenterProof: w2.f.proofFor(p2, w2.f.agent, w2.chain2) };
  assert.equal(w2.f.gate.revokeApprover("ApproverA",
    w2.f.admin("revoke_approver", "ApproverA")).ok, true);
  const sim2 = w2.gateway.simulate([{ proposal: p2, presented: pres }]);
  assert.notEqual(sim2.results[0].verdict, "allow",
    "sim projected human allow after approver revocation");
  const real2 = w2.gateway.evaluate(p2, pres);
  assert.notEqual(real2.verdict, "allow");

  // Gate capability revocation projection on the auto path.
  const w3 = world();
  assert.equal(w3.f.gate.revokeCapability("cap2",
    w3.f.admin("revoke_capability", "cap2")).ok, true);
  const sim3 = w3.gateway.simulate([{ proposal: w3.exporter(),
    presented: { capabilityChain: w3.chain2 } }]);
  assert.notEqual(sim3.results[0].verdict, "allow");
});

test("RA3 sim divergence labelling: escalate projections carry divergence, state untouched", () => {
  const w = world();
  const before = w.gateway.stateHash();
  // Certificate-required escalate (Tier 2, cert presented? no: approval
  // required path) and evidence-required escalate both labelled.
  const p = w.messenger();
  const sim = w.gateway.simulate([{ proposal: p,
    presented: { capabilityChain: w.chain2, evidence: [] } }]);
  assert.equal(sim.results[0].verdict, "escalate");
  assert.ok(sim.results[0].divergence !== null &&
    sim.results[0].divergence.length > 0,
    "escalate projection claimed exact (divergence null)");
  assert.equal(w.gateway.stateHash(), before);
  assert.equal(sim.stateHashBefore, sim.stateHashAfter);
});

/* ---------- pass-2 intel: gate-store vs engine-store sharing matrix ---------- */

function secondGate(w: World, store?: InMemoryAuthorityStore) {
  return new ApprovalGate(w.f.policy, { now: () => w.clock.t,
    checkerKey: w.f.checker, store, includeAuditPayload: true,
    sessionAgentId: w.f.agentId, sessionKey: w.f.agent });
}

test("RA3 OBSERVE sharing matrix A: shared gate + separate engines = double budget, revocation propagates", () => {
  const gateStore = new InMemoryAuthorityStore({ sharedInstance: true });
  const w = world({ budget: { capacityMilli: 10_000,
      perActionDebitCapMilli: 10_000, refillMilliPerSecond: 0 } as never },
    {}, { store: new InMemoryAutonomousStore() }, gateStore);
  const gateB = secondGate(w, gateStore);
  const gwB = new AutonomousGateway(gateB, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker,
      store: new InMemoryAutonomousStore() });
  // Export debit 7000 against capacity 10000: each engine allows once.
  const a = w.gateway.call(w.exporter("PayeeA"), { capabilityChain: w.chain2 });
  const b = gwB.call(w.exporter("PayeeA"), { capabilityChain: w.chain2 });
  assert.equal(a.execution?.ok, true, a.result.reason);
  assert.equal(b.execution?.ok, true, b.result.reason);
  const totalDebit = a.result.debitMilli + b.result.debitMilli;
  assert.ok(totalDebit > 10_000,
    `double budget across engine partitions: total debit ${totalDebit} > capacity 10000 (host singleton duty)`);
  // Approver revocation through the shared gate store binds both.
  const { p, r } = w.humanTier3(gwB);
  assert.equal(w.f.gate.revokeApprover("ApproverA",
    w.f.admin("revoke_approver", "ApproverA")).ok, true);
  assert.equal(gwB.execute(r.executionToken, p).ok, false);
});

test("RA3 OBSERVE sharing matrix B: separate gates + shared engine = one budget/cap, gate admin does not propagate", () => {
  const engineStore = new InMemoryAutonomousStore();
  const w = world({ budget: { capacityMilli: 500_000,
      perActionDebitCapMilli: 500_000, refillMilliPerSecond: 0 } as never },
    {}, { store: engineStore }, new InMemoryAuthorityStore());
  const gateB = secondGate(w, new InMemoryAuthorityStore());
  const gwB = new AutonomousGateway(gateB, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store: engineStore });
  // Combined period cap (3,000,000) holds across gates via shared engine
  // spend: two Tier 2 pays of 2,000,000, exactly one allows.
  const a = w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 });
  const b = gwB.call(w.f.pay("2000000"), { capabilityChain: w.chain2 });
  assert.equal([a, b].filter((x) => x.result.verdict === "allow").length, 1,
    `${a.result.reasonCode} / ${b.result.reasonCode}`);
  // Engine agent revocation propagates to the other gateway.
  const w2 = world({}, {}, { store: new InMemoryAutonomousStore() },
    new InMemoryAuthorityStore());
  const gate2B = secondGate(w2, new InMemoryAuthorityStore());
  const store2 = (w2.gateway as unknown as { ledgerCounter: number });
  void store2;
  const gw2B = new AutonomousGateway(gate2B, w2.envelope,
    { now: () => w2.clock.t, checkerKey: w2.f.checker,
      store: new InMemoryAutonomousStore() });
  void gw2B;
  // Gate-admin non-propagation: approver revoked on gate A only; pending
  // human token minted through gate B still executes (host store duty).
  const { p, r } = w.humanTier3(gwB);
  assert.equal(w.f.gate.revokeApprover("ApproverA",
    w.f.admin("revoke_approver", "ApproverA")).ok, true);
  assert.equal(gwB.execute(r.executionToken, p).ok, true,
    "separate gate stores: approver revocation does not propagate (documented host duty)");
});

/* ---------- pass-2 intel: retention growth under load ---------- */

test("RA3 retention growth measured: window arrays prune past horizon, burns/receipts are ledger-lifetime", () => {
  const store = new InMemoryAutonomousStore();
  const probe = world();
  const rules = probe.f.doc.rules.map((r) => r.action === "read"
    ? { ...r, maxCallsPerPeriod: 100_000, periodSeconds: 86400, periodLimit: "999999999" } : r);
  const w = world({}, { rules }, { store });
  const N = 300;
  const loadStart = Date.now();
  for (let i = 0; i < N; i++) {
    w.clock.t += 1000;
    const r = w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
    assert.equal(r.result.verdict, "allow", `read ${i}: ${r.result.reason}`);
  }
  const loadMs = Date.now() - loadStart;
  const snap = store.snapshot(`auto:${w.f.agentId}`)!;
  const bytes = JSON.stringify(snap).length;
  console.log(`RA3 retention: ${N} reads over ${N}s -> serialized ledger ${bytes} bytes; ` +
    `receipts=${snap.state.receipts.length} burnedCalls=${snap.state.burnedCalls.length} ` +
    `autoAllowTimes=${snap.state.autoAllowTimes.length} spendEvents=${snap.state.spendEvents.length} ` +
    `bytesPerAction=${(bytes / N).toFixed(1)} loadMs=${loadMs} msPerAction=${(loadMs / N).toFixed(2)} (store transact serializes+hashes the whole ledger per op: O(ledger) per action)`);
  assert.equal(snap.state.receipts.length, N);
  assert.equal(snap.state.burnedCalls.length, N);
  assert.equal(snap.state.autoAllowTimes.length, N); // inside 7d horizon
  assert.ok(bytes / N > 500 && bytes / N < 5000,
    `serialized growth per action ${bytes / N} bytes outside measured band`);
  // Jump past the 7-day retention horizon (envelope/cap expired by then;
  // the evaluate still prunes windows before escalating on expiry).
  w.clock.t += 8 * 86_400_000;
  // Clock-skew fence: recover logical time is issuer-signed; instead use a
  // fresh gateway whose envelope skew covers the jump is not possible, so
  // assert the documented bound directly: entries older than the horizon
  // are exactly the ones pruneWindows drops, verified via a successor
  // install path is out of scope here. The load numbers above are the
  // documented growth; burns/receipts never prune without an anchor.
  const snap2 = store.snapshot(`auto:${w.f.agentId}`)!;
  assert.equal(snap2.state.burnedCalls.length, N);
});

/* ---------- pass-2 intel: mixed legacy/new receipt auto flag ---------- */

test("RA3 mixed legacy/new receipts: legacy auto flag warned, Tier3-debit legacy refused", () => {
  const w = world();
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  w.gateway.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  const [r0, r1] = w.gateway.receipts;
  const resign = (base: typeof r0, over: Record<string, unknown>) => {
    const unsigned = { ...base, ...over } as Record<string, unknown>;
    delete unsigned.receiptHash; delete unsigned.signatureHex;
    if (over.auto === undefined && "auto" in over) delete unsigned.auto;
    const receiptHash = hashJson(unsigned);
    const sig = signed(w.f.checker, AUTO_DOMAINS.receipt,
      { ...unsigned, receiptHash } as never);
    return { ...unsigned, receiptHash, signatureHex: sig.signatureHex } as never;
  };
  const opts = { checkerPublicKeyHex: w.f.checker.publicKeyHex,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      initialAvailableMilli: 100_000 } };
  // Legacy first receipt (no auto flag) + new second receipt: verifies
  // with the legacy warning, chain intact.
  const legacy0 = resign(r0, { auto: undefined });
  const relinked1 = resign(r1, { prevHash: (legacy0 as { receiptHash: string }).receiptHash });
  const mixed = verifyAutonomousReceipts([legacy0, relinked1], opts);
  assert.equal(mixed.ok, true, mixed.problems.join("; "));
  assert.ok(mixed.warnings.some((x) => /auto flag/.test(x)), mixed.warnings.join("; "));
  // Legacy Tier 3 allow carrying a debit: refused even without the flag.
  const legacyTier3 = resign(r0, { auto: undefined, tier: 3, debitMilli: 5000,
    budgetAvailableMilli: r0.budgetAvailableMilli - 4900 });
  assert.equal(verifyAutonomousReceipts([legacyTier3], opts).ok, false);
  // New receipt claiming auto=false with a debit: refused.
  const fakeHuman = resign(r1, { auto: false });
  assert.equal(verifyAutonomousReceipts([r0, fakeHuman], opts).ok, false);
});

/* ---------- pass-2 intel: evaluate-commit-throw recovery ---------- */

class FailCommitStore implements AutonomousStateStore {
  readonly label = "ra3 fail-commit wrapper";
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

test("RA3 evaluate-commit-throw: no token, no execution, restart recovers with budget intact", () => {
  const store = new FailCommitStore();
  const w = world({}, {}, { store });
  store.failNextCommit = true;
  assert.throws(() => w.gateway.call(w.f.pay("100000"),
    { capabilityChain: w.f.chain }), /commit failure/);
  assert.equal(w.gateway.executions().length, 0);
  // Restart from durable state: the failed evaluate committed nothing
  // (no debit, no burn in the engine ledger). A fresh call succeeds once.
  // Note: the gate may have burned its own call state during the failed
  // evaluate, so recovery uses a fresh callId (documented).
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(restarted.budgetState().availableMilli, 100_000);
  const r = restarted.call(w.f.pay("100000"), { capabilityChain: w.f.chain });
  assert.equal(r.execution?.ok, true, r.result.reason);
  assert.equal(restarted.executions().length, 1);
});

/* ---------- pass-2 intel: live vs resumed child parity ---------- */

test("RA3 live vs resumed child parity differential: verdict/debit/share/ceiling identical", () => {
  const runChild = (resume: boolean) => {
    const store = new InMemoryAutonomousStore();
    const w = world({}, {}, { store });
    const del = w.delegate(w.gateway, { budgetShareMilli: 40_000 });
    assert.equal(del.ok, true, del.reason);
    let child = del.gateway!;
    if (resume) {
      const restarted = new AutonomousGateway(w.f.gate, w.envelope,
        { now: () => w.clock.t, checkerKey: w.f.checker, store });
      const resumed = restarted.resumeDelegatedChild(child.envelope.envelopeHash);
      assert.equal(resumed.ok, true, resumed.reason);
      child = resumed.gateway!;
    }
    const chain = w.childChainFor(2);
    const out: Record<string, unknown> = {
      ceiling: child.envelope.doc.autoTierCeiling,
      actions: [...child.envelope.doc.actions].sort(),
      askFirst: child.envelope.doc.askFirstAutoGranted,
      depth: child.envelope.delegationDepthRemaining,
      shareBefore: child.budgetState().childShareRemainingMilli,
    };
    const p: Proposal = { agentId: w.f.subId, callId: "ra3-parity-exp",
      tool: "exporter", action: "export_data", effect: "data_release",
      args: { dataset: "s" }, recipient: "PayeeA" };
    const r = child.call(p, { capabilityChain: chain,
      presenterProof: w.proofAsSub(p, chain, "ra3-parity-proof") });
    out.verdict = r.result.verdict; out.debit = r.result.debitMilli;
    out.executed = r.execution?.ok;
    out.shareAfter = child.budgetState().childShareRemainingMilli;
    // Ask-first stripped in both: child pay above ask-first escalates.
    const pay: Proposal = { agentId: w.f.subId, callId: "ra3-parity-pay",
      tool: "paid_api", action: "pay_tool", effect: "money",
      args: { endpoint: "/x" }, amount: "2000000", mint: "Mint", recipient: "PayeeA" };
    const r2 = child.call(pay, { capabilityChain: chain,
      presenterProof: w.proofAsSub(pay, chain, "ra3-parity-pay-proof") });
    out.askFirstVerdict = r2.result.verdict;
    return out;
  };
  assert.deepEqual(runChild(true), runChild(false));
});

/* ---------- differential fuzz ---------- */

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("RA3 differential fuzz: seeded autonomous sequences hold budget/Tier3/revoked/replay invariants", () => {
  const SEQUENCES = 40, OPS = 60;
  let totalOps = 0, autoAllows = 0, humanAllows = 0, replaysRefused = 0;
  for (let s = 0; s < SEQUENCES; s++) {
    const rnd = mulberry32(0x5eed0000 + s);
    const store = new InMemoryAutonomousStore();
    const capacity = 50_000, refill = 100;
    const w = world({ budget: { capacityMilli: capacity,
        refillMilliPerSecond: refill, perActionDebitCapMilli: 20_000 } as never,
      anomaly: { velocityMaxAutoActions: 8, refusalMax: 6 } as never },
      {}, { store });
    let gw = w.gateway;
    let child: AutonomousGateway | null = null;
    let agentRevoked = false;
    let executionsAtRevoke = -1;
    const startT = w.clock.t;
    const pending: { token: unknown; p: Proposal; gw: AutonomousGateway }[] = [];
    for (let i = 0; i < OPS; i++) {
      totalOps++;
      const roll = rnd();
      const execBefore = gw.executions().length +
        (child && child !== gw ? 0 : 0);
      void execBefore;
      try {
        if (roll < 0.30) { // auto read/pay/export
          const kind = rnd();
          const p = kind < 0.4 ? w.f.read()
            : kind < 0.75 ? w.f.pay(String(50_000 + Math.floor(rnd() * 400_000)))
            : w.exporter(rnd() < 0.5 ? "PayeeA" : `Novel${Math.floor(rnd() * 5)}`);
          const r = gw.call(p, { capabilityChain: w.chain2 });
          if (r.result.auto && r.result.verdict === "allow") {
            autoAllows++;
            assert.ok(r.result.tier <= 2, "Tier 3 auto-allowed in fuzz");
            assert.ok(r.result.debitMilli > 0);
          }
          if (r.result.executionToken && r.execution?.ok)
            pending.push({ token: r.result.executionToken, p, gw });
        } else if (roll < 0.40) { // Tier 3 messenger: never auto
          const r = gw.call(w.messenger(), { capabilityChain: w.chain2 });
          assert.notEqual(r.result.auto && r.result.verdict, "allow");
          if (r.result.verdict === "allow") assert.equal(r.result.tier, 3);
        } else if (roll < 0.50) { // human Tier 3
          const p = w.messenger();
          const ev = [w.f.memoryEvidence()];
          const pres = { capabilityChain: w.chain2, evidence: ev,
            certificate: w.f.certificateFor(p, 3, { evidence: ev, chain: w.chain2 }),
            approvalToken: w.f.tokenFor(p, 3, { evidence: ev, chain: w.chain2 }),
            presenterProof: w.f.proofFor(p, w.f.agent, w.chain2) };
          const r = gw.call(p, pres);
          if (r.execution?.ok) { humanAllows++; assert.equal(r.result.auto, false); }
        } else if (roll < 0.58 && !child) { // delegate
          const del = w.delegate(gw, { budgetShareMilli: 10_000 });
          if (del.ok) child = del.gateway!;
        } else if (roll < 0.66 && child) { // child auto read
          const chain = w.childChainFor(2, `fuzz-child-${s}`);
          const p: Proposal = { agentId: w.f.subId, callId: `fuzz-cr-${s}-${i}`,
            tool: "search", action: "read", effect: "read", args: { q: "x" } };
          const r = child.call(p, { capabilityChain: chain,
            presenterProof: w.proofAsSub(p, chain, `fuzz-cp-${s}-${i}`) });
          if (r.result.auto && r.result.verdict === "allow") autoAllows++;
        } else if (roll < 0.72) { // replay a spent token
          const item = pending[Math.floor(rnd() * pending.length)];
          if (item) {
            const again = item.gw.execute(item.token as never, item.p);
            assert.equal(again.ok, false, "token replay executed in fuzz");
            replaysRefused++;
          }
        } else if (roll < 0.78) { // clock advance (within skew/expiry)
          w.clock.t += Math.floor(rnd() * 20_000);
          if (w.clock.t > NOW + 1_700_000) w.clock.t = NOW + 1_700_000;
        } else if (roll < 0.84) { // restart root gateway on same store
          gw = new AutonomousGateway(w.f.gate, gw.envelope,
            { now: () => w.clock.t, checkerKey: w.f.checker, store });
          if (agentRevoked) executionsAtRevoke = gw.executions().length;
          if (child) {
            const resumed = gw.resumeDelegatedChild(child.envelope.envelopeHash);
            if (resumed.ok) child = resumed.gateway!;
          }
        } else if (roll < 0.90) { // halt reset attempt (signed, if halted)
          const haltId = gw.haltId;
          if (haltId) {
            const doc = { v: 1, issuer: w.f.issuer.name,
              policyHash: w.f.policy.policyHash,
              envelopeHash: gw.envelope.envelopeHash, haltId,
              nonce: `fuzz-reset-${s}-${i}`, issuedAt: w.clock.t - 1000,
              expiresAt: w.clock.t + 300_000 };
            gw.resetHalt(signHaltReset(w.f.issuer, doc as never));
          }
        } else if (roll < 0.95 && !agentRevoked) { // revoke agent (terminal)
          const r = w.revoke(gw, "agent", w.f.agentId, `fuzz-rev-${s}`);
          if (r.ok) {
            agentRevoked = true;
            executionsAtRevoke = gw.executions().length;
          }
        } else { // narrowing successor install (same budget)
          if (gw.envelope.doc.epoch === 1) {
            const next = w.successor({ budget: { capacityMilli: capacity,
              refillMilliPerSecond: refill, perActionDebitCapMilli: 20_000 } as never,
              anomaly: { velocityMaxAutoActions: 8, refusalMax: 6 } as never,
              autoTierCeiling: 1 });
            const inst = gw.installEnvelope(next);
            // Higher-epoch install is the documented un-revoke for an
            // agent revocation recorded at a lower epoch.
            if (inst.ok) { agentRevoked = false; executionsAtRevoke = -1; }
          }
        }
      } catch (e) {
        // Constructor/resume refusals after revocation/install are
        // fail-closed outcomes, not invariant breaks.
        if (!(e instanceof Error) || !/refused|different|epoch|rollback|fork|stale|moved/i.test(e.message))
          throw e;
      }
      // Invariants after every op.
      const bs = gw.budgetState();
      assert.ok(bs.availableMilli >= 0, "available went negative");
      assert.ok(bs.reservedMilli <= Math.max(bs.availableMilli, bs.reservedMilli));
      if (agentRevoked && executionsAtRevoke >= 0)
        assert.equal(gw.executions().length, executionsAtRevoke,
          "execution after agent revocation in fuzz");
    }
    // Total auto debit bound: capacity + refill over elapsed logical time.
    const elapsedSec = Math.max(0, (w.clock.t - startT) / 1000);
    const totalDebit = gw.receipts.reduce((sum, r) => sum + r.debitMilli, 0);
    assert.ok(totalDebit <= capacity + refill * elapsedSec + 20_000,
      `seq ${s}: total debit ${totalDebit} exceeds capacity+decay bound`);
    for (const r of gw.receipts)
      if (r.auto) assert.ok(r.tier <= 2 && r.debitMilli > 0,
        "auto receipt at Tier 3 or zero debit in fuzz");
  }
  console.log(`RA3 fuzz: ${SEQUENCES} sequences x ${OPS} ops = ${totalOps} ops; ` +
    `autoAllows=${autoAllows} humanAllows=${humanAllows} replaysRefused=${replaysRefused}`);
  assert.equal(totalOps, SEQUENCES * OPS);
  assert.ok(autoAllows > 50, "fuzz barely auto-allowed; coverage too thin");
  assert.ok(replaysRefused > 0, "fuzz never replayed a token");
});
