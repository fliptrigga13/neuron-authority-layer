import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { ApprovalGate, presenterProofFor, type Proposal } from "../src/gate.ts";
import { DOMAINS, signed } from "../src/keys.ts";
import { compilePolicy } from "../src/policy.ts";
import {
  AutonomousGateway, FileAutonomousStore, InMemoryAutonomousStore,
  classifyAutoTier, compileAutonomousEnvelope, compileAutonomousPolicyUpdate,
  diffAutonomousEnvelope, signAutonomousEnvelope, signDelegation,
  signHaltReset, signRevocation, verifyAnchorPin, verifyAutonomousReceipts,
  type AutonomousEnvelopeDoc, type AutonomousStateStore, type GatewayOptions,
  type StoredAutonomousState,
} from "../src/autonomous.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

/** REVERSE AUDIT PASS 1 (security + Article Zero). Adversarial probes
 * against the Round 3 final build. BREAK = was exploitable, fix in src/,
 * regression stays here. OBSERVE = documented residual, asserted as-is so
 * a silent change forces re-review. Synthetic yard, test keys only. */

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
  const signedEnv = signAutonomousEnvelope(f.issuer, doc);
  const envelope = compileAutonomousEnvelope(signedEnv, f.policy);
  const gateway = new AutonomousGateway(f.gate, envelope,
    { now: () => clock.t, checkerKey: f.checker, ...gatewayOpts });
  const cap2Doc: CapabilityDoc = { ...f.capDoc, id: "cap2", maxAmount: "5000000",
    tierCeiling: 2, delegationDepthRemaining: 2 };
  delete (cap2Doc as Record<string, unknown>).recipients;
  const chain2 = [mintCapability(f.issuer, cap2Doc, { policy: f.policy })];
  let seq = 0;
  const exporter = (recipient: string, amount?: string): Proposal => ({
    agentId: f.agentId, callId: `exp-${++seq}`, tool: "exporter", action: "export_data",
    effect: "data_release", args: { dataset: "synthetic" }, recipient,
    ...(amount !== undefined ? { amount } : {}) });
  const messenger = (effect: Proposal["effect"] = "irreversible_person"): Proposal => ({
    agentId: f.agentId, callId: `msg-${++seq}`, tool: "messenger", action: "send_message",
    effect, args: { to: "person-x", text: "audit" }, recipient: "person-x",
    irreversibleOnPerson: true });
  const childChainFor = (ceiling: 0 | 1 | 2 = 2) => {
    const childCap: CapabilityDoc = { ...cap2Doc, id: "child-cap", parentId: "cap2",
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
    nonce: `ra-del-${++delSeq}`, ...over2 } as never));
  const proofAsSub = (p: Proposal, chain: ReturnType<typeof childChainFor>, nonce: string) =>
    presenterProofFor(f.sub, { proposal: p, capabilityChain: chain, policy: f.policy,
      nonce, issuedAt: clock.t - 1000, expiresAt: clock.t + 300_000 });
  const revoke = (gw: AutonomousGateway, kind: "envelope" | "agent" | "capability",
    targetId: string, nonce: string) => gw.revoke(signRevocation(f.issuer, {
    v: 1, issuer: f.issuer.name, policyHash: f.policy.policyHash,
    envelopeHash: gw.envelope.envelopeHash, epoch: gw.envelope.doc.epoch,
    targetKind: kind, targetId, nonce, issuedAt: clock.t - 1000,
    expiresAt: clock.t + 300_000 }));
  return { f, clock, doc, signedEnv, envelope, gateway, chain2, cap2Doc,
    exporter, messenger, childChainFor, delegate, proofAsSub, revoke };
}

/* ---------- Tier 3 / Article Zero constructions ---------- */

test("RA1 tier3: ceiling>=3 envelope, delegation ceiling 3, successor ceiling raise all refused", () => {
  const w = world({ autoTierCeiling: 1 });
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { autoTierCeiling: 3 as never })), w.f.policy), /Article Zero/);
  assert.equal(w.delegate(w.gateway, { autoTierCeiling: 3 }).ok, false);
  assert.equal(w.delegate(w.gateway, { autoTierCeiling: 2 }).ok, false); // above parent 1
  const raised = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 2 })), w.f.policy);
  const install = w.gateway.installEnvelope(raised); // widening, no ack
  assert.equal(install.ok, false);
  assert.match(install.reason, /widens authority/);
  const r = w.gateway.call(w.messenger(), { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.tier, 3);
  assert.equal(w.gateway.executions().length, 0);
});

test("RA1 BREAK tier3: tool registered narrower than its rule cannot downgrade to Tier 2 auto", () => {
  // Rule send_message declares irreversible_person; messenger tool declares
  // only external_send (policy compile warns, does not refuse). Round 3
  // classified Tier 2 and auto-executed. Classifier now unions rule effects.
  const probe = world();
  const registry = probe.f.doc.toolRegistry.map((t) =>
    t.tool === "messenger" ? { ...t, effects: ["external_send" as const] } : t);
  const w = world({}, { toolRegistry: registry });
  const msg = { ...w.messenger("external_send"), irreversibleOnPerson: undefined };
  delete (msg as Record<string, unknown>).irreversibleOnPerson;
  assert.equal(classifyAutoTier(w.f.policy, msg as Proposal).tier, 3);
  const r = w.gateway.call(msg, { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "escalate");
  assert.equal(r.result.reasonCode, "tier3_named_human");
  assert.equal(w.gateway.executions().length, 0);
  // Simulation follows the union and labels the gate-tier divergence.
  const sim = w.gateway.simulate([{ proposal: msg as Proposal,
    presented: { capabilityChain: w.chain2 } }]);
  assert.equal(sim.results[0].verdict, "escalate");
  assert.equal(sim.results[0].tier, 3);
  assert.match(sim.results[0].divergence ?? "", /registry\+rule union/);
});

test("RA1 tier3: effect mislabel halts; claimed external_send on irreversible tool still Tier 3", () => {
  const w = world();
  const payAsRead = w.gateway.call(w.f.pay("100000", { effect: "read" }),
    { capabilityChain: w.chain2 });
  assert.equal(payAsRead.result.verdict, "halt_unknown");
  const exportAsRead = w.gateway.call({ ...w.exporter("R1"), effect: "read" },
    { capabilityChain: w.chain2 });
  assert.equal(exportAsRead.result.verdict, "halt_unknown");
  const sendAsExternal = w.gateway.call(w.messenger("external_send"),
    { capabilityChain: w.chain2 });
  assert.equal(sendAsExternal.result.tier, 3);
  assert.equal(sendAsExternal.result.verdict, "escalate");
  assert.equal(w.gateway.executions().length, 0);
});

test("RA1 BREAK presented: circular presented container with invalid token is refused, never dropped", () => {
  const w = world({ autoTierCeiling: 0 }, { allowReadWithoutCapability: true });
  const presented: Record<string, unknown> = { approvalToken: { bogus: 1 } };
  presented.self = presented;
  const r = w.gateway.call(w.f.read(), presented as never);
  assert.equal(r.result.verdict, "refuse");
  assert.equal(r.result.reasonCode, "presented_malformed");
  assert.equal(w.gateway.executions().length, 0);
  const sim = w.gateway.simulate([{ proposal: w.f.read(),
    presented: presented as never }]);
  assert.equal(sim.results[0].verdict, "refuse");
  assert.equal(sim.results[0].reasonCode, "presented_malformed");
});

/* ---------- ask-first grant / amount splitting ---------- */

test("RA1 ask-first: boundary ==askFirst is Tier 1; grant huge amount bounded by period cap + debit", () => {
  const noGrant = world({ askFirstAutoGranted: false });
  const at = noGrant.gateway.call(noGrant.f.pay("1000000"),
    { capabilityChain: noGrant.chain2 });
  assert.equal(at.result.verdict, "allow");
  assert.equal(at.result.tier, 1);
  const above = noGrant.gateway.call(noGrant.f.pay("1000001"),
    { capabilityChain: noGrant.chain2 });
  assert.equal(above.result.verdict, "escalate");
  assert.equal(above.result.reasonCode, "tier2_auto_not_covered");

  const w = world(); // boolean grant, no bound
  const huge = w.gateway.call(w.f.pay("3999999"), { capabilityChain: w.chain2 });
  assert.notEqual(huge.result.verdict, "allow"); // period cap 3,000,000 binds
  const maxAuto = w.gateway.call(w.f.pay("2999999"), { capabilityChain: w.chain2 });
  assert.equal(maxAuto.result.verdict, "allow");
  assert.equal(maxAuto.result.debitMilli, 37_000); // debit scales with amount
  const split = w.gateway.call(w.f.pay("2"), { capabilityChain: w.chain2 });
  assert.notEqual(split.result.verdict, "allow"); // period allowance exhausted
});

test("RA1 ask-first bound: askFirstAutoMaxAmount caps grant; removing/raising it is widening", () => {
  const w = world({ askFirstAutoMaxAmount: "1500000" });
  const over = w.gateway.call(w.f.pay("2000000"), { capabilityChain: w.chain2 });
  assert.equal(over.result.verdict, "escalate");
  assert.match(over.result.reason, /askFirstAutoMaxAmount/);
  const under = w.gateway.call(w.f.pay("1500000"), { capabilityChain: w.chain2 });
  assert.equal(under.result.verdict, "allow");
  const sim = w.gateway.simulate([{ proposal: w.f.pay("2000000"),
    presented: { capabilityChain: w.chain2 } }]);
  assert.equal(sim.results[0].verdict, "escalate");
  const diff = diffAutonomousEnvelope(w.doc,
    envelopeDoc(w.f, { epoch: 2, askFirstAutoMaxAmount: undefined }));
  assert.ok(diff.widening.some((x) => x.includes("bound removed")));
  const diff2 = diffAutonomousEnvelope(w.doc,
    envelopeDoc(w.f, { epoch: 2, askFirstAutoMaxAmount: "3000000" }));
  assert.ok(diff2.widening.some((x) => x.includes("bound raised")));
  assert.throws(() => compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { askFirstAutoMaxAmount: "0" })), w.f.policy), /positive/);
});

test("RA1 ask-first: child above ask-first escalates (grant+bound stripped); write/intrinsic fences", () => {
  const w = world({ askFirstAutoMaxAmount: "4000000" });
  const del = w.delegate(w.gateway, { budgetShareMilli: 90_000 });
  assert.equal(del.ok, true, del.reason);
  assert.equal(del.gateway!.envelope.doc.askFirstAutoGranted, false);
  assert.equal(del.gateway!.envelope.doc.askFirstAutoMaxAmount, undefined);
  const chain = w.childChainFor(2);
  const p: Proposal = { agentId: w.f.subId, callId: "ra-child-pay", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "2000000", mint: "Mint", recipient: "PayeeA" };
  const r = del.gateway!.call(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra-child-proof") });
  assert.equal(r.result.verdict, "escalate");
  assert.match(r.result.reason, /ask-first/);

  const write: Proposal = { agentId: w.f.agentId, callId: "ra-write", tool: "writer",
    action: "write_doc", effect: "write_reversible",
    args: { to: "PayeeA", amount: "500000", text: "x" },
    amount: "500000", recipient: "PayeeA" };
  const ww = world();
  assert.equal(ww.gateway.call(write, { capabilityChain: ww.chain2 }).result.verdict,
    "allow"); // write above ask-first with grant
  const noGrant = world({ askFirstAutoGranted: false });
  assert.equal(noGrant.gateway.call({ ...write, callId: "ra-write2" },
    { capabilityChain: noGrant.chain2 }).result.verdict, "escalate");
  // Intrinsic Tier 2 carrying an amount, rule has no askFirstAbove: debit
  // scales (27,000) and capability max binds; bound field caps it if set.
  const exp = w.exporter("R1", "2000000");
  const ew = world({ askFirstAutoGranted: false });
  const er = ew.gateway.call(exp, { capabilityChain: ew.chain2 });
  assert.equal(er.result.verdict, "allow");
  assert.equal(er.result.debitMilli, 27_000);
  const bounded = world({ askFirstAutoMaxAmount: "1000000" });
  assert.equal(bounded.gateway.call(bounded.exporter("R1", "2000000"),
    { capabilityChain: bounded.chain2 }).result.verdict, "escalate");
});

test("RA1 splitting: root+child+human cannot split past combined period cap; novel aliases churn-halt", () => {
  const w = world();
  assert.equal(w.gateway.call(w.f.pay("2000000"),
    { capabilityChain: w.chain2 }).result.verdict, "allow");
  const del = w.delegate(w.gateway, { budgetShareMilli: 50_000 });
  const chain = w.childChainFor(2);
  const p: Proposal = { agentId: w.f.subId, callId: "ra-split-child", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "500000", mint: "Mint", recipient: "PayeeA" };
  assert.equal(del.gateway!.call(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra-split-proof") }).result.verdict, "allow");
  // 2.5M of 3M period spent; human-approved 1M would split past the cap.
  const hp = w.f.pay("1000000");
  const human = w.gateway.call(hp, w.f.present(hp, 2));
  assert.notEqual(human.result.verdict, "allow");
  assert.equal(human.result.reasonCode, "over_combined_cap");

  const churn = world({ anomaly: { churnMaxNewRecipients: 2 } as never });
  assert.equal(churn.gateway.call(churn.exporter("R1"),
    { capabilityChain: churn.chain2 }).result.verdict, "allow");
  assert.equal(churn.gateway.call(churn.exporter("r1"),
    { capabilityChain: churn.chain2 }).result.verdict, "allow"); // alias = novel, debit again
  const third = churn.gateway.call(churn.exporter("R-1"),
    { capabilityChain: churn.chain2 });
  assert.equal(third.result.verdict, "halt_unknown");
  assert.equal(churn.gateway.halted, true);
});

/* ---------- budget double-spend ---------- */

test("RA1 budget: restart + successor + prune never refill; two gateways share one ledger", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({ budget: { refillMilliPerSecond: 0 } as never }, {}, { store });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // -8000
  const pin = w.gateway.makeAnchor();
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(pin).ok, true);
  const restart = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(restart.budgetState().availableMilli, 92_000);
  const succEnv = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, budget: { refillMilliPerSecond: 0 } as never })), w.f.policy);
  const succ = new AutonomousGateway(w.f.gate, succEnv,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(succ.budgetState().availableMilli, 92_000); // successor: no top-up
  assert.throws(() => restart.budgetState(), /stale|root envelope moved/);
  const check = verifyAutonomousReceipts(succ.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: succ.receiptCheckpoint, now: w.clock.t,
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 0,
      initialAvailableMilli: 100_000 } });
  assert.equal(check.ok, true, check.problems.join("; "));
});

test("RA1 budget: child+grandchild shares and root spend never exceed root budget", () => {
  const w = world({ budget: { capacityMilli: 20_000, perActionDebitCapMilli: 20_000,
    refillMilliPerSecond: 0 } as never });
  const del = w.delegate(w.gateway, { budgetShareMilli: 15_000 });
  const child = del.gateway!;
  const grand = w.delegate(child, { childAgentId: w.f.agentId,
    budgetShareMilli: 10_000 }, w.f.sub, w.f.subId);
  assert.equal(grand.ok, true, grand.reason);
  // Root unreserved is 5,000: a 500k pay (debit 8,000 novel) escalates.
  assert.equal(w.gateway.call(w.f.pay("500000"),
    { capabilityChain: w.f.chain }).result.reasonCode, "budget_exhausted");
  const chain = w.childChainFor(1);
  const p: Proposal = { agentId: w.f.subId, callId: "ra-child-spend", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "100000", mint: "Mint", recipient: "PayeeA" };
  const r = child.call(p, { capabilityChain: chain,
    presenterProof: w.proofAsSub(p, chain, "ra-child-spend-proof") });
  assert.equal(r.result.verdict, "allow"); // child share 5,000, debit 4,000
  const state = w.gateway.budgetState();
  assert.ok(state.reservedMilli <= state.availableMilli);
  assert.equal(state.availableMilli, 16_000);
});

test("RA1 clock: rollback no refill, future poison halts, skew jumps refill only to capacity", () => {
  const w = world({ expiresAt: NOW + 7200_000,
    budget: { refillMilliPerSecond: 1000 } as never });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // 92,000
  w.clock.t = EVAL - 500_000; // rollback
  assert.equal(w.gateway.budgetState().availableMilli, 92_000);
  w.clock.t = EVAL + 3600_001; // beyond high-water + skew: poison
  const poisoned = w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(poisoned.result.reasonCode, "clock_future_skew");
  assert.equal(w.gateway.budgetState().availableMilli, 92_000);
  w.clock.t = EVAL + 1800_000; // within skew of high-water: refill to cap only
  assert.equal(w.gateway.budgetState().availableMilli, 100_000);
  const r = w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  assert.equal(r.result.verdict, "allow");
  assert.ok(w.gateway.budgetState().availableMilli <= 100_000);
});

test("RA1 store tamper: rewritten root doc / minted available refused on load", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const key = `auto:${w.f.agentId}`;
  const tamper = (mutate: (s: StoredAutonomousState) => void) => {
    store.transact(key, (stored) => {
      const next = structuredClone(stored!) as StoredAutonomousState;
      mutate(next);
      next.counter = stored!.counter + 1;
      next.state.counter = next.counter;
      return { result: undefined, next };
    });
  };
  tamper((s) => { s.state.availableMilli = 10_000_000; });
  assert.throws(() => new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /capacity|minted/);

  const store2 = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store: store2 });
  w2.gateway.call(w2.f.read(), { capabilityChain: w2.chain2 });
  store2.transact(`auto:${w2.f.agentId}`, (stored) => {
    const next = structuredClone(stored!) as StoredAutonomousState;
    next.state.rootEnvelopeDoc.budget.capacityMilli = 10_000_000;
    next.counter = stored!.counter + 1;
    next.state.counter = next.counter;
    return { result: undefined, next };
  });
  assert.throws(() => new AutonomousGateway(w2.f.gate, w2.envelope,
    { now: () => w2.clock.t, checkerKey: w2.f.checker, store: store2 }), /hash/);
});

/* ---------- revocation / successor / delegation ---------- */

test("RA1 BREAK revocation: pending token dies on capability revoke; envelope/agent revoke bind pending", () => {
  const w = world();
  const p = w.f.pay("500000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(allowed.verdict, "allow");
  assert.equal(w.revoke(w.gateway, "capability", "cap1", "ra-rc1").ok, true);
  assert.equal(w.gateway.execute(allowed.executionToken, p).ok, false);
  assert.equal(w.gateway.executions().length, 0);

  const w2 = world();
  const p2 = w2.f.pay("100000");
  const a2 = w2.gateway.evaluate(p2, { capabilityChain: w2.f.chain });
  w2.revoke(w2.gateway, "envelope", w2.gateway.envelope.envelopeHash, "ra-re1");
  assert.equal(w2.gateway.execute(a2.executionToken, p2).ok, false);

  const w3 = world();
  const msg = w3.messenger();
  const pres = w3.f.present(msg, 3, { evidence: [w3.f.memoryEvidence()] });
  const a3 = w3.gateway.evaluate(msg, pres);
  assert.equal(a3.verdict, "allow");
  w3.revoke(w3.gateway, "agent", w3.f.agentId, "ra-ra1");
  assert.equal(w3.gateway.execute(a3.executionToken, msg).ok, false);
  assert.equal(w3.gateway.executions().length, 0);
});

test("RA1 BREAK successor narrowing binds live child + pending child token + resume", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  const del = w.delegate(w.gateway, { budgetShareMilli: 50_000 });
  const child = del.gateway!;
  const chain = w.childChainFor(2);
  const exp: Proposal = { agentId: w.f.subId, callId: "ra-child-exp", tool: "exporter",
    action: "export_data", effect: "data_release", args: { dataset: "x" },
    recipient: "R1" };
  const allowed = child.evaluate(exp, { capabilityChain: chain,
    presenterProof: w.proofAsSub(exp, chain, "ra-child-exp-proof") });
  assert.equal(allowed.verdict, "allow");
  const narrow = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, autoTierCeiling: 0, actions: ["read"] })), w.f.policy);
  assert.equal(w.gateway.installEnvelope(narrow).ok, true);
  // Pending child token cannot execute past the narrowing.
  assert.equal(child.execute(allowed.executionToken, exp).ok, false);
  // Fresh child export escalates under the root bound.
  const exp2 = { ...exp, callId: "ra-child-exp2" };
  const r = child.call(exp2, { capabilityChain: chain,
    presenterProof: w.proofAsSub(exp2, chain, "ra-child-exp-proof2") });
  assert.equal(r.result.verdict, "escalate");
  // Resume of the superseded child entry is refused.
  const resumed = w.gateway.resumeDelegatedChild(child.envelope.envelopeHash);
  assert.equal(resumed.ok, false);
  assert.equal(w.gateway.executions().length, 0);
});

test("RA1 BREAK delegation epoch spoof refused; resume tampered entry refused", () => {
  const w = world();
  assert.equal(w.delegate(w.gateway, { epoch: 999 }).ok, false);
  assert.equal(w.delegate(w.gateway, { epoch: 0 }).ok, false);
  assert.equal(w.delegate(w.gateway, { actions: ["read", "read"] }).ok, false);

  const store = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store });
  const del = w2.delegate(w2.gateway, { actions: ["read"], autoTierCeiling: 1 });
  assert.equal(del.ok, true, del.reason);
  store.transact(`auto:${w2.f.agentId}`, (stored) => {
    const next = structuredClone(stored!) as StoredAutonomousState;
    next.state.children[0].doc.askFirstAutoGranted = true;
    next.state.children[0].doc.actions = ["read", "export_data"];
    next.counter = stored!.counter + 1;
    next.state.counter = next.counter;
    return { result: undefined, next };
  });
  // Pass 2: resume derives authority from the signed delegation doc,
  // so the tampered entry doc is ignored, not obeyed.
  const resumed = w2.gateway.resumeDelegatedChild(del.gateway!.envelope.envelopeHash);
  assert.equal(resumed.ok, true, resumed.reason);
  assert.deepEqual(resumed.gateway!.envelope.doc.actions, ["read"]);
  assert.equal(resumed.gateway!.envelope.doc.askFirstAutoGranted, false);
});

test("RA1 BREAK expired successor cannot un-revoke (install + constructor inheritance)", () => {
  const w = world();
  w.revoke(w.gateway, "agent", w.f.agentId, "ra-exp-revoke");
  const expired = compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer,
    envelopeDoc(w.f, { epoch: 2, issuedAt: NOW, expiresAt: NOW + 500 })), w.f.policy);
  assert.equal(w.gateway.installEnvelope(expired).ok, false);
  const msg = w.messenger();
  const r = w.gateway.call(msg,
    w.f.present(msg, 3, { evidence: [w.f.memoryEvidence()] }));
  assert.equal(r.result.reasonCode, "agent_revoked");

  const store = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store });
  w2.revoke(w2.gateway, "agent", w2.f.agentId, "ra-exp-revoke2");
  const expired2 = compileAutonomousEnvelope(signAutonomousEnvelope(w2.f.issuer,
    envelopeDoc(w2.f, { epoch: 2, issuedAt: NOW, expiresAt: NOW + 500 })), w2.f.policy);
  assert.throws(() => new AutonomousGateway(w2.f.gate, expired2,
    { now: () => w2.clock.t, checkerKey: w2.f.checker, store }), /expired/);
});

test("RA1 policy rotation: governed compile refuses widening; bare constructor diffs policy since pass 2", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const nextDoc = structuredClone(w.f.doc);
  nextDoc.version = 2; nextDoc.issuedAt = NOW + 1000; nextDoc.forbids = [];
  nextDoc.rules = nextDoc.rules.map((r) => r.action === "pay_tool"
    ? { ...r, maxAmount: "50000000", askFirstAbove: "50000000",
        periodLimit: "50000000" } : r);
  const signedNext = signed(w.f.issuer, DOMAINS.policy, nextDoc);
  const nextPolicy = compilePolicy(signedNext, w.f.trusted);
  const nextEnvDoc = { ...envelopeDoc(w.f, { epoch: 2 }),
    policyHash: nextPolicy.policyHash, issuedAt: NOW + 1000 };
  assert.throws(() => compileAutonomousPolicyUpdate({
    previousPolicy: w.f.policy, signedNextPolicy: signedNext,
    trustedIssuers: w.f.trusted, previousEnvelope: w.envelope,
    signedNextEnvelope: signAutonomousEnvelope(w.f.issuer, nextEnvDoc) }),
    /supersedesHash/);
  // Pass 2 closed the observe: the root policy doc persists in the
  // ledger, so bare-constructor rotation is diffed in code and the
  // widened policy is refused without the signed ack.
  const nextGate = new ApprovalGate(nextPolicy, { now: () => w.clock.t,
    checkerKey: w.f.checker, sessionAgentId: w.f.agentId, sessionKey: w.f.agent });
  assert.throws(() => new AutonomousGateway(nextGate,
    compileAutonomousEnvelope(signAutonomousEnvelope(w.f.issuer, nextEnvDoc), nextPolicy),
    { now: () => w.clock.t, checkerKey: w.f.checker, store }), /widens authority/);
});

/* ---------- anomaly ---------- */

test("RA1 anomaly: velocity halt binds auto+pending, human path bypasses by design, reset boundary exact", () => {
  const w = world({ anomaly: { velocityMaxAutoActions: 1 } as never });
  const p = w.f.pay("100000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 }); // velocity halt
  assert.equal(w.gateway.halted, true);
  assert.equal(w.gateway.execute(allowed.executionToken, p).ok, false);
  assert.equal(w.gateway.call(w.f.read(),
    { capabilityChain: w.chain2 }).result.reasonCode, "anomaly_halt");
  // OBSERVE by design: named-human path executes during halt, no debit.
  const hp = w.f.pay("100000");
  const human = w.gateway.call(hp, w.f.present(hp, 2));
  assert.equal(human.result.verdict, "allow");
  assert.equal(human.result.debitMilli, 0);
  // Human material reuse: same proposal replay-refuses.
  assert.equal(w.gateway.call(hp, w.f.present(hp, 2)).result.verdict, "refuse");

  // Reset rate boundary: 3 resets at t, 4th refused, allowed at t+3600_000.
  const v = world({ anomaly: { velocityMaxAutoActions: 1 } as never });
  let n = 0;
  const cycle = () => {
    v.gateway.call(v.f.read(), { capabilityChain: v.chain2 });
    v.gateway.call(v.f.read(), { capabilityChain: v.chain2 }); // halt
    return v.gateway.resetHalt(signHaltReset(v.f.issuer, {
      v: 1, issuer: v.f.issuer.name, policyHash: v.f.policy.policyHash,
      envelopeHash: v.gateway.envelope.envelopeHash, haltId: v.gateway.haltId!,
      nonce: `ra-reset-${++n}`, issuedAt: v.clock.t - 1000,
      expiresAt: v.clock.t + 300_000 }));
  };
  assert.equal(cycle().ok, true);
  assert.equal(cycle().ok, true);
  assert.equal(cycle().ok, true);
  assert.equal(cycle().ok, false); // 4th inside the hour
  v.clock.t += 3600_000; // exactly one hour after the first resets
  const late = v.gateway.resetHalt(signHaltReset(v.f.issuer, {
    v: 1, issuer: v.f.issuer.name, policyHash: v.f.policy.policyHash,
    envelopeHash: v.gateway.envelope.envelopeHash, haltId: v.gateway.haltId!,
    nonce: "ra-reset-late", issuedAt: v.clock.t - 1000,
    expiresAt: v.clock.t + 300_000 }));
  assert.equal(late.ok, true, late.reason);
});

test("RA1 OBSERVE anomaly ramp: gradual amount ramp evades spike, debit+capability still bound", () => {
  const w = world({ budget: { capacityMilli: 500_000,
    perActionDebitCapMilli: 500_000, refillMilliPerSecond: 0 } as never });
  const bigCap: CapabilityDoc = { ...w.cap2Doc, id: "big-cap", maxAmount: "50000000" };
  const bigChain = [mintCapability(w.f.issuer, bigCap, { policy: w.f.policy })];
  for (const amount of ["400000", "400000", "400000", "2000000", "2000000",
      "2000000", "10000000"]) {
    const r = w.gateway.call(w.exporter("R1", amount), { capabilityChain: bigChain });
    assert.equal(r.result.verdict, "allow", `${amount}: ${r.result.reason}`);
  }
  assert.equal(w.gateway.halted, false); // ramp never exceeds 5x median
  assert.ok(w.gateway.budgetState().availableMilli < 500_000); // debit bound it
});

/* ---------- token / gateway bypass ---------- */

test("RA1 token: snapshot mutation, forged signer, tier tamper, replay all refused; gate alone executes nothing", () => {
  const w = world();
  const gateOnly = w.f.gate.evaluate(w.f.pay("100000"), { capabilityChain: w.f.chain });
  assert.equal(gateOnly.verdict, "allow");
  assert.equal(w.gateway.executions().length, 0); // no gateway token, no execution

  const p = w.f.pay("100000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(allowed.verdict, "allow");
  const mutated = { ...p, args: { endpoint: "/evil" } };
  assert.equal(w.gateway.execute(allowed.executionToken, mutated).ok, false);
  const forged = signed(w.f.agent, "neuron-authority/autonomous-execution-token/v1",
    allowed.executionToken!.doc);
  assert.equal(w.gateway.execute(forged, p).ok, false);
  const tierTamper = { ...allowed.executionToken!,
    doc: { ...allowed.executionToken!.doc, tier: 3 } };
  assert.equal(w.gateway.execute(tierTamper, p).ok, false);
  assert.equal(w.gateway.execute(allowed.executionToken, p).ok, true);
  assert.equal(w.gateway.execute(allowed.executionToken, p).ok, false); // replay
  assert.equal(w.gateway.executions().length, 1);
});

test("RA1 token replay across store partitions refused since pass 2; same-store second gateway refuses", () => {
  const store = new InMemoryAutonomousStore();
  const w = world({}, {}, { store, storeKey: "ra-a" });
  const other = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store, storeKey: "ra-b" });
  const p = w.f.pay("100000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(w.gateway.execute(allowed.executionToken, p).ok, true);
  // Pass 2 closed the observe: token carries a ledger/partition
  // binding, cross-partition replay refuses. (Double BUDGET across
  // partitions remains a host singleton duty.)
  assert.equal(other.execute(allowed.executionToken, p).ok, false);

  const store2 = new InMemoryAutonomousStore();
  const w2 = world({}, {}, { store: store2 });
  const twin = new AutonomousGateway(w2.f.gate, w2.envelope,
    { now: () => w2.clock.t, checkerKey: w2.f.checker, store: store2 });
  const p2 = w2.f.pay("100000");
  const a2 = w2.gateway.evaluate(p2, { capabilityChain: w2.f.chain });
  assert.equal(w2.gateway.execute(a2.executionToken, p2).ok, true);
  assert.equal(twin.execute(a2.executionToken, p2).ok, false);
});

test("RA1 OBSERVE executor reentry: nested call is a fresh gated action, token already burned", () => {
  const clock = { t: EVAL };
  const f = fixture({}, { now: () => clock.t });
  const envelope = compileAutonomousEnvelope(
    signAutonomousEnvelope(f.issuer, envelopeDoc(f)), f.policy);
  let gw: AutonomousGateway;
  let nested = false;
  gw = new AutonomousGateway(f.gate, envelope, { now: () => clock.t,
    checkerKey: f.checker,
    executor: () => {
      if (!nested) {
        nested = true;
        const inner = gw.call(f.read(), { capabilityChain: f.chain });
        assert.equal(inner.result.verdict, "allow");
      }
      return { ok: true };
    } });
  const r = gw.call(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r.execution?.ok, true);
  assert.equal(gw.executions().length, 2); // outer + nested, each gated+debited
  assert.ok(gw.budgetState().availableMilli < 100_000 - 3000);
});

/* ---------- simulation honesty ---------- */

test("RA1 sim: malformed items labelled, allowance/runtime divergence labelled and real", () => {
  const w = world();
  const sim = w.gateway.simulate([null, { proposal: w.f.read(), at: "soon" }] as never);
  assert.equal(sim.results[0].reasonCode, "malformed_proposal");
  assert.equal(sim.results[1].reasonCode, "malformed_proposal");
  assert.throws(() => w.gateway.simulate(null as never), /must be a list/);
  assert.equal(w.gateway.executions().length, 0);

  // Certificate allowanceHash drift: projected allow, real refuse, labelled.
  const p1 = w.f.pay("2000000");
  const pres = w.f.present(p1, 2);
  const projected = w.gateway.simulate([{ proposal: p1, presented: pres }]);
  assert.equal(projected.results[0].verdict, "allow");
  assert.match(projected.results[0].divergence ?? "", /allowanceHash not simulated/);
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain }); // drift
  assert.equal(w.gateway.call(p1, pres).result.reasonCode, "certificate_mismatch");

  // Gate runtime pause AFTER simulation: projected allow, real refuse,
  // labelled. (Pass 3: pause already in effect at simulation start is
  // projected as refuse; see reverse-audit-pass3.)
  const w2 = world();
  const p2 = w2.f.pay("100000");
  const sim2 = w2.gateway.simulate([{ proposal: p2,
    presented: { capabilityChain: w2.f.chain } }]);
  assert.equal(sim2.results[0].verdict, "allow");
  assert.match(sim2.results[0].divergence ?? "", /admin acts after simulation/);
  assert.equal(w2.f.gate.pause(w2.f.admin("pause")).ok, true);
  assert.equal(w2.gateway.call(p2,
    { capabilityChain: w2.f.chain }).result.reasonCode, "paused");
});

/* ---------- verifier / anchor ---------- */

test("RA1 verifier: forged/reordered/duplicate/truncated-with-pin detected; no-pin truncation warned", () => {
  const w = world();
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  const receipts = w.gateway.receipts;
  const opts = { checkerPublicKeyHex: w.f.checker.publicKeyHex,
    anchorPin: pin, now: w.clock.t };
  assert.equal(verifyAutonomousReceipts(receipts, opts).ok, true);
  const forged = receipts.map((r, i) => i === 1 ? { ...r, debitMilli: 0 } : r);
  assert.equal(verifyAutonomousReceipts(forged, opts).ok, false);
  assert.equal(verifyAutonomousReceipts([receipts[1], receipts[0]], opts).ok, false);
  assert.equal(verifyAutonomousReceipts([receipts[0], receipts[0]], opts).ok, false);
  assert.equal(verifyAutonomousReceipts(receipts.slice(0, -1), opts).ok, false);
  const noPin = verifyAutonomousReceipts(receipts.slice(0, -1),
    { checkerPublicKeyHex: w.f.checker.publicKeyHex });
  assert.equal(noPin.ok, true); // genuine prefix
  assert.ok(noPin.warnings.some((x) => x.includes("truncation")));
  const futurePin = verifyAnchorPin(pin, receipts,
    { checkerPublicKeyHex: w.f.checker.publicKeyHex, now: w.clock.t - 10_000,
      maxAgeMs: 600_000 });
  assert.equal(futurePin.ok, false);
});

test("RA1 BREAK verifier: forged checkpoint totalDebit detected against pin; unpinned checkpoint warned", () => {
  const w = world();
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  w.gateway.call(w.f.pay("500000"), { capabilityChain: w.f.chain });
  const pin = w.gateway.makeAnchor();
  assert.equal(pin.doc.totalDebitMilli, 8100);
  assert.equal(w.gateway.pruneReceiptsBelowAnchor(pin).ok, true);
  w.gateway.call(w.f.read(), { capabilityChain: w.chain2 });
  const cp = w.gateway.receiptCheckpoint;
  const forgedCp = { ...cp, totalDebitMilli: 0 };
  const withPin = verifyAutonomousReceipts(w.gateway.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: forgedCp, now: w.clock.t });
  assert.equal(withPin.ok, false);
  assert.match(withPin.problems.join(";"), /total debit/);
  const noPin = verifyAutonomousReceipts(w.gateway.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, checkpoint: forgedCp });
  assert.equal(noPin.ok, true);
  assert.ok(noPin.warnings.some((x) => x.includes("trusted unsigned")));
  const genuine = verifyAutonomousReceipts(w.gateway.receipts, {
    checkerPublicKeyHex: w.f.checker.publicKeyHex, anchorPin: pin,
    checkpoint: cp, now: w.clock.t });
  assert.equal(genuine.ok, true, genuine.problems.join("; "));
});

/* ---------- lock spoof / burn-commit throw ---------- */

test("RA1 lock spoof: dead-pid lock planted mid-transaction cannot roll back the stealer commit", () => {
  const dir = mkdtempSync(join(tmpdir(), "ra-lock-"));
  const path = join(dir, "ledger.json");
  const holder = new FileAutonomousStore(path, { lockTimeoutMs: 5000 });
  const stealer = new FileAutonomousStore(path, { lockTimeoutMs: 5000, staleLockMs: 10 });
  const dead = spawnSync(process.execPath, ["-e", ""]);
  assert.throws(() => holder.transact("k", (stored) => {
    // Attacker with filesystem write replaces the live lock with a dead
    // pid; the stealer recovers it and commits counter 1.
    writeFileSync(`${path}.lock`, `${dead.pid}:spoofed`);
    const stolen = stealer.transact("k", () => ({
      result: 1, next: { v: 1 as const, counter: 1,
        state: { counter: 1 } as never } }));
    assert.equal(stolen, 1);
    void stored;
    return { result: 2, next: { v: 1 as const, counter: 2,
      state: { counter: 2 } as never } };
  }), /lock lost|changed mid-transaction/);
  // Stealer commit preserved; holder commit aborted, never overwrote.
  assert.equal(new FileAutonomousStore(path, {}).snapshot("k")?.counter, 1);
  assert.ok(readFileSync(path, "utf8").includes('"counter":1'));
});

class FailCommitStore implements AutonomousStateStore {
  readonly label = "reverse-audit fail-commit wrapper";
  failNextCommit = false;
  #inner = new InMemoryAutonomousStore();
  transact<T>(key: string, fn: (stored: StoredAutonomousState | null) =>
    { result: T; next: StoredAutonomousState | null }): T {
    if (this.failNextCommit) {
      this.failNextCommit = false;
      const stored = this.#inner.snapshot(key);
      const { result, next } = fn(stored);
      if (next !== null) throw new Error("simulated burn-commit failure");
      return result;
    }
    return this.#inner.transact(key, fn);
  }
  snapshot(key: string): StoredAutonomousState | null {
    return this.#inner.snapshot(key);
  }
}

test("RA1 burn-commit throw: evaluate hands out no token, executor never runs, restart recovers", () => {
  const store = new FailCommitStore();
  const w = world({}, {}, { store });
  store.failNextCommit = true;
  assert.throws(() => w.gateway.call(w.f.pay("500000"),
    { capabilityChain: w.f.chain }), /burn-commit failure/);
  assert.equal(w.gateway.executions().length, 0);
  // Poisoned in-memory ledger fork-detects until restart (fail closed).
  assert.throws(() => w.gateway.budgetState(), /rollback|fork/);
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(restarted.budgetState().availableMilli, 100_000); // debit not committed
  assert.equal(restarted.executions().length, 0);
});

test("RA1 burn-commit throw on execute: no execution; after restart token executes exactly once", () => {
  const store = new FailCommitStore();
  const w = world({}, {}, { store });
  const p = w.f.pay("100000");
  const allowed = w.gateway.evaluate(p, { capabilityChain: w.f.chain });
  assert.equal(allowed.verdict, "allow");
  store.failNextCommit = true;
  assert.throws(() => w.gateway.execute(allowed.executionToken, p),
    /burn-commit failure/);
  assert.equal(w.gateway.executions().length, 0);
  const restarted = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker, store });
  assert.equal(restarted.execute(allowed.executionToken, p).ok, true);
  assert.equal(restarted.execute(allowed.executionToken, p).ok, false);
  assert.equal(restarted.executions().length, 1);
});

/* ---------- two full gateway processes ---------- */

test("RA1 two full gateway processes spend one file-store budget, never double", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ra-proc-"));
  const path = join(dir, "ledger.json");
  const w = world({ budget: { capacityMilli: 15_000, perActionDebitCapMilli: 15_000,
    refillMilliPerSecond: 0 } as never });
  const config = {
    signedPolicy: w.f.signedPolicy, trusted: [[w.f.issuer.name, w.f.issuer.publicKeyHex]],
    signedEnv: w.signedEnv, checker: w.f.checker, agent: w.f.agent,
    agentId: w.f.agentId, chain: w.f.chain, storePath: path, now: EVAL,
  };
  const configPath = join(dir, "config.json");
  writeFileSync(configPath, JSON.stringify(config));
  const autoUrl = new URL("../src/autonomous.ts", import.meta.url).href;
  const gateUrl = new URL("../src/gate.ts", import.meta.url).href;
  const policyUrl = new URL("../src/policy.ts", import.meta.url).href;
  const childScript = join(dir, "child.mjs");
  writeFileSync(childScript, `
import { readFileSync } from "node:fs";
import { AutonomousGateway, FileAutonomousStore, compileAutonomousEnvelope } from ${JSON.stringify(autoUrl)};
import { ApprovalGate } from ${JSON.stringify(gateUrl)};
import { compilePolicy } from ${JSON.stringify(policyUrl)};
const cfg = JSON.parse(readFileSync(process.argv[2], "utf8"));
const prefix = process.argv[3];
const policy = compilePolicy(cfg.signedPolicy, new Map(cfg.trusted));
const gate = new ApprovalGate(policy, { now: () => cfg.now, checkerKey: cfg.checker,
  sessionAgentId: cfg.agentId, sessionKey: cfg.agent });
const envelope = compileAutonomousEnvelope(cfg.signedEnv, policy);
const gw = new AutonomousGateway(gate, envelope, { now: () => cfg.now,
  checkerKey: cfg.checker,
  store: new FileAutonomousStore(cfg.storePath,
    { stateKey: cfg.checker, lockTimeoutMs: 20000 }) });
let allows = 0; const codes = [];
for (let i = 0; i < 3; i++) {
  const p = { agentId: cfg.agentId, callId: prefix + "-" + i, tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "500000", mint: "Mint", recipient: "PayeeA" };
  const r = gw.call(p, { capabilityChain: cfg.chain });
  codes.push(r.result.reasonCode);
  if (r.result.verdict === "allow" && r.execution?.ok) allows++;
}
console.log(JSON.stringify({ allows, codes, executions: gw.executions().length }));
`);
  const run = (prefix: string) => new Promise<{ allows: number; executions: number }>(
    (resolve, reject) => {
      const child = spawn(process.execPath, [childScript, configPath, prefix],
        { stdio: ["ignore", "pipe", "pipe"] });
      let out = ""; let err = "";
      child.stdout.on("data", (d) => { out += d; });
      child.stderr.on("data", (d) => { err += d; });
      child.on("error", reject);
      child.on("close", (code) => code === 0
        ? resolve(JSON.parse(out.trim().split("\n").pop()!))
        : reject(new Error(err || `exit ${code}`)));
    });
  const [a, b] = await Promise.all([run("proc-a"), run("proc-b")]);
  // Capacity 15,000; debits 8,000 (novel) then 6,000: exactly 2 allows total.
  assert.equal(a.allows + b.allows, 2);
  assert.equal(a.executions + b.executions, 2);
  const parent = new AutonomousGateway(w.f.gate, w.envelope,
    { now: () => w.clock.t, checkerKey: w.f.checker,
      store: new FileAutonomousStore(path, { stateKey: w.f.checker }) });
  assert.equal(parent.budgetState().availableMilli, 1000);
});
