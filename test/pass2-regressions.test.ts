import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture, NOW, EVAL } from "./fixture.ts";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import { compilePolicy, compilePolicyUpdate, type PolicyDoc } from "../src/policy.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import {
  ApprovalGate, approvalRenderingFor, signAdmin, signFreshStartAck,
  signSuccessorReset, type Proposal,
} from "../src/gate.ts";
import { makeHeadPin } from "../src/neuron.ts";
import { makeBundle, verifyApprovalLog, verifyBundle } from "../src/verify.ts";
import { createGateHandler, createGatePlugin } from "../src/plugin.ts";
import { InMemoryAuthorityStore } from "../src/store.ts";
import { hashJson } from "../src/canonical.ts";
import {
  burnPlanForAllow, callCapFor, deriveTier, windowCount, windowSum,
} from "../src/decision.ts";

/* Reverse-audit pass 2 fix regressions: M1 prune/clock/recovery,
 * M2 successor proof, M3 inherited pending, residuals, privacy,
 * WYSIWYS, growth bounds, differential spec. Synthetic only. */

function successor(f: ReturnType<typeof fixture>, overrides: Partial<PolicyDoc> = {}) {
  const doc: PolicyDoc = { ...f.doc, version: 2, supersedesHash: f.policy.policyHash, ...overrides };
  const { policy } = compilePolicyUpdate(f.policy, signed(f.issuer, DOMAINS.policy, doc), f.trusted);
  return policy;
}
function succChain(f: ReturnType<typeof fixture>, policy: ReturnType<typeof successor>) {
  const capDoc: CapabilityDoc = { ...f.capDoc, id: `cap-${policy.policyHash.slice(0, 8)}`,
    policyHash: policy.policyHash, expiresAt: NOW + 7 * 86_400_000 };
  return [mintCapability(f.issuer, capDoc, { policy })];
}
const logPins = (f: ReturnType<typeof fixture>, receipts: never[], policy = f.policy) => ({
  pin: makeHeadPin(receipts), pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
  pinnedPolicyHash: policy.policyHash,
});

/* ---------------- M1: ratchet + prune + recovery ---------------- */

test("M1: stepwise clock ratchet + recovery cannot refill period cap", () => {
  let now = EVAL;
  const f = fixture({ expiresAt: NOW + 7 * 86_400_000 }, { now: () => now });
  const chain = [mintCapability(f.issuer,
    { ...f.capDoc, expiresAt: NOW + 7 * 86_400_000 }, { policy: f.policy })];
  for (let i = 0; i < 6; i++)
    assert.equal(f.gate.evaluate(f.pay("500000"), { capabilityChain: chain }).verdict, "allow");
  assert.equal(f.gate.evaluate(f.pay("500000"), { capabilityChain: chain }).reasonCode,
    "over_period_cap");
  // Ratchet host clock forward in <1h steps past the 24h window. Each
  // evaluate advances high-water; pruning must NOT delete the spend
  // history (retention is recovery-floor-bounded, floor = issuance).
  for (let i = 0; i < 25; i++) {
    now += 3_500_000;
    f.gate.evaluate(f.read(), { capabilityChain: chain });
  }
  assert.ok(f.gate.exportState().priorSpendEvents
    .filter((e) => e.action === "pay_tool").length >= 6,
    "spend history retained through ratchet (no prune below floor)");
  // Restore real clock; issuer performs the documented recovery.
  now = EVAL + 2000;
  const recovery = signAdmin(f.issuer, { v: 1, action: "clock_recovery",
    target: String(EVAL + 2000), policyHash: f.policy.policyHash, nonce: "clk-m1",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.recoverClock(EVAL + 2000, recovery).ok, true);
  const after = f.gate.evaluate(f.pay("500000"), { capabilityChain: chain });
  assert.equal(after.verdict, "refuse", "cap must not refill after recovery");
  assert.equal(after.reasonCode, "over_period_cap");
  // Recovery below the floor (now EVAL+2000) is refused.
  const belowFloor = signAdmin(f.issuer, { v: 1, action: "clock_recovery",
    target: String(EVAL + 1000), policyHash: f.policy.policyHash, nonce: "clk-m1b",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.recoverClock(EVAL + 1000, belowFloor).ok, false);
});

test("M1: burned admin nonce cannot resurrect via ratchet + recovery", () => {
  let now = EVAL;
  const f = fixture({ expiresAt: NOW + 7 * 86_400_000 }, { now: () => now });
  const chain = [mintCapability(f.issuer,
    { ...f.capDoc, expiresAt: NOW + 7 * 86_400_000 }, { policy: f.policy })];
  assert.equal(f.gate.pause(f.admin("pause")).ok, true);
  const unpause = signAdmin(f.issuer, { v: 1, action: "unpause", target: null,
    policyHash: f.policy.policyHash, nonce: "unpause-m1",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.unpauseRuntime(unpause).ok, true);
  for (let i = 0; i < 25; i++) {
    now += 3_500_000;
    f.gate.evaluate(f.read(), { capabilityChain: chain });
  }
  now = EVAL + 2000;
  const recovery = signAdmin(f.issuer, { v: 1, action: "clock_recovery",
    target: String(EVAL + 2000), policyHash: f.policy.policyHash, nonce: "clk-m1c",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.recoverClock(EVAL + 2000, recovery).ok, true);
  // Pause again, then replay the burned unpause inside its doc window.
  assert.equal(f.gate.pause(f.admin("pause")).ok, true);
  const replay = f.gate.unpauseRuntime(unpause);
  assert.equal(replay.ok, false, "burned admin nonce stays burned");
  assert.match(replay.reason, /replay/);
  assert.equal(f.gate.paused, true);
});

/* ---------------- M2: successor proof ---------------- */

test("M2a: fresh-compile rotation omitting supersedesHash fails; signed fresh-start ack opens", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate1.evaluate(f.pay("500000"), { capabilityChain: f.chain }).verdict, "allow");
  assert.equal(gate1.pause(f.admin("pause")).ok, true);
  // Rotation compiled fresh, supersedesHash omitted (the likely typo).
  const rotation = compilePolicy(
    signed(f.issuer, DOMAINS.policy, { ...f.doc, version: 2 }), f.trusted);
  assert.throws(() => new ApprovalGate(rotation, { checkerKey: f.checker, store,
    now: () => EVAL }), /fresh-compile rotation|freshStartAck/);
  // Ack naming a different policy is refused.
  const wrongAck = signFreshStartAck(f.issuer, { v: 1, issuer: f.issuer.name,
    policyHash: f.policy.policyHash, issuedAt: NOW + 500 });
  assert.throws(() => new ApprovalGate(rotation, { checkerKey: f.checker, store,
    now: () => EVAL, freshStartAck: wrongAck }), /fresh-start ack refused/);
  // Signed ack naming this policy: explicit fresh start, unpaused.
  const ack = signFreshStartAck(f.issuer, { v: 1, issuer: f.issuer.name,
    policyHash: rotation.policyHash, issuedAt: NOW + 500 });
  const fresh = new ApprovalGate(rotation, { checkerKey: f.checker, store,
    now: () => EVAL, freshStartAck: ack });
  assert.equal(fresh.paused, false);
  // Reconstruction of the proven fresh partition needs no ack again.
  assert.equal(new ApprovalGate(rotation, { checkerKey: f.checker, store,
    now: () => EVAL }).paused, false);
});

test("M2b: stray predecessor construction manufactures no inheritance proof", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  const succ = successor(f);
  // Merely constructed, never evaluated/administered: no partition at
  // all, and a stray initialized-but-empty partition has no genesis.
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker, store,
    now: () => EVAL, predecessorPolicyHash: f.policy.policyHash }), /missing/);
  store.transact(f.policy.policyHash, () => undefined);
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker, store,
    now: () => EVAL, predecessorPolicyHash: f.policy.policyHash }), /genesis marker/);
  // A real committed decision creates the signed genesis marker.
  assert.equal(gate1.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent,
    predecessorPolicyHash: f.policy.policyHash });
  assert.equal(gate2.paused, false);
});

test("M2d: fork successors refused; predecessor sealed on inheritance and on reset", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate1.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
  const succA = successor(f);
  const gateA = new ApprovalGate(succA, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent,
    predecessorPolicyHash: f.policy.policyHash });
  // Reconstruction of the same successor is idempotent.
  assert.ok(new ApprovalGate(succA, { checkerKey: f.checker, store, now: () => EVAL,
    predecessorPolicyHash: f.policy.policyHash }));
  // A different successor fork is refused, by inheritance and by reset.
  const succB = successor(f, { version: 3 });
  assert.throws(() => new ApprovalGate(succB, { checkerKey: f.checker, store,
    now: () => EVAL, predecessorPolicyHash: f.policy.policyHash }), /fork|claimed/);
  const resetB = signSuccessorReset(f.issuer, { v: 1, issuer: f.issuer.name,
    predecessorPolicyHash: f.policy.policyHash, successorPolicyHash: succB.policyHash,
    issuedAt: NOW + 500 });
  assert.throws(() => new ApprovalGate(succB, { checkerKey: f.checker, store,
    now: () => EVAL, predecessorPolicyHash: f.policy.policyHash,
    successorResetAck: resetB }), /fork|claimed/);
  // Predecessor sealed: evaluate halts, admin refuses.
  assert.equal(gate1.evaluate(f.pay("100000"), { capabilityChain: f.chain }).reasonCode,
    "policy_superseded");
  assert.equal(gate1.pause(f.admin("pause")).ok, false);
  // Successor still decides.
  assert.equal(gateA.evaluate(f.pay("100000"),
    { capabilityChain: succChain(f, succA) }).verdict, "allow");
});

/* ---------------- M3: inherited pending recovery ---------------- */

test("M3: pending clock-recovery blocks inheritance until flushed; successor log verifies", () => {
  let now = EVAL;
  const f = fixture({}, { now: () => now });
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => now,
    sessionAgentId: f.agentId, sessionKey: f.agent, includeAuditPayload: true });
  const payloads: unknown[] = [];
  payloads.push(gate1.evaluate(f.pay("100000"), { capabilityChain: f.chain }).auditPayload);
  now = EVAL + 1800_000; // within-skew poison
  payloads.push(gate1.evaluate(f.pay("100000"), { capabilityChain: f.chain }).auditPayload);
  now = EVAL + 2000;
  const recovery = signAdmin(f.issuer, { v: 1, action: "clock_recovery",
    target: String(EVAL + 2000), policyHash: f.policy.policyHash, nonce: "clk-m3",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 });
  assert.equal(gate1.recoverClock(EVAL + 2000, recovery).ok, true);
  const succ = successor(f);
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker, store,
    now: () => now, predecessorPolicyHash: f.policy.policyHash }), /pending/);
  // Flush with one predecessor decision; its log verifies disclosed.
  const flushed = gate1.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(flushed.verdict, "allow");
  assert.ok(flushed.receipt.clockRecovery);
  payloads.push(flushed.auditPayload);
  const predCheck = verifyApprovalLog(gate1.receipts, f.policy,
    { ...logPins(f, gate1.receipts as never[]), disclosedPayloads: payloads as never });
  assert.equal(predCheck.ok, true, predCheck.problems.join(";"));
  // Now inheritance succeeds and the genuine successor log verifies.
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => now,
    sessionAgentId: f.agentId, sessionKey: f.agent, includeAuditPayload: true,
    predecessorPolicyHash: f.policy.policyHash });
  const initialState = gate2.exportInitialState();
  const r = gate2.evaluate(f.pay("100000"), { capabilityChain: succChain(f, succ) });
  assert.equal(r.verdict, "allow");
  const check = verifyApprovalLog(gate2.receipts, succ,
    { ...logPins(f, gate2.receipts as never[], succ), initialState,
      disclosedPayloads: [r.auditPayload] as never });
  assert.equal(check.ok, true, check.problems.join(";"));
});

/* ---------------- Residuals ---------------- */

test("residuals: store method swap, plugin unsigned gate, checker-invalid mark, pre-revoke", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  // Swapping store methods post-construction has no effect (wrapped).
  const evil = () => { throw new Error("swapped"); };
  (store as { transact: unknown }).transact = evil;
  (store as { snapshot: unknown }).snapshot = evil;
  (store as { inheritState: unknown }).inheritState = evil;
  (store as { listPartitions: unknown }).listPartitions = evil;
  (store as { claimSuccessor: unknown }).claimSuccessor = evil;
  assert.equal(gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
  assert.equal(gate.receipts.length, 1);

  const replay = ApprovalGate.forUnsignedReplay_TEST_ONLY(f.policy, { now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.throws(() => createGateHandler(replay, { agentIdHex: f.agentId }), /unsigned TEST_ONLY/);
  assert.throws(() => createGatePlugin(replay, { agentIdHex: f.agentId }), /unsigned TEST_ONLY/);

  const badChecker = new ApprovalGate(f.policy,
    { checkerKey: generateTestKey("TEST wrong checker"), now: () => EVAL,
      sessionAgentId: f.agentId, sessionKey: f.agent });
  const halted = badChecker.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(halted.verdict, "halt_unknown");
  assert.equal(halted.receipt.receiptMark, "unsigned-halt");
  assert.equal(halted.receipt.signatureHex, "");
  const check = verifyApprovalLog([halted.receipt], f.policy,
    { ...logPins(f, [halted.receipt] as never[]), allowUnsignedTestReceipts: true });
  assert.equal(check.ok, false, "unsigned-halt is never evidence");

  const g = fixture();
  const preRevoke = g.gate.revokeApprover("Nobody", g.admin("revoke_approver", "Nobody"));
  assert.equal(preRevoke.ok, false);
  assert.match(preRevoke.reason, /not a named approver/);
  assert.equal(g.gate.revokeApprover("ApproverA", g.admin("revoke_approver", "ApproverA")).ok, true);
});

/* ---------------- Privacy ---------------- */

test("privacy: salted commitments defeat dictionary attack; reasons scrubbed; audit opt-in", () => {
  const f = fixture();
  const prior = f.gate.exportState();
  const p = f.pay("200000");
  const result = f.gate.evaluate(p, { capabilityChain: f.chain });
  assert.equal(result.verdict, "allow");
  const r = result.receipt;
  // Unsalted dictionary scans find nothing.
  for (let amt = 0; amt <= 500_000; amt += 1000) {
    assert.notEqual(r.amountHash, hashJson({ amount: String(amt) }));
    assert.notEqual(r.spendCommitment, hashJson({ spend: {
      action: "pay_tool", amount: String(amt), at: r.completedAt,
      callKey: `${p.agentId}:${p.callId}` } }));
  }
  assert.notEqual(r.recipientHash, hashJson({ recipient: "PayeeA" }));
  assert.notEqual(r.callHash, hashJson({ burn: "call", key: `${p.agentId}:${p.callId}` }));
  const salt = result.auditPayload!.commitmentSalt!;
  assert.ok(salt && !JSON.stringify(r).includes(salt), "salt not in receipt");
  // Salt disclosed only in the audit bundle; bundle verifies.
  const bundle = makeBundle({ signedPolicy: f.signedPolicy, evaluatedAt: EVAL,
    result, disclosePlaintext: true, ...prior });
  assert.equal(bundle.commitmentSalt, salt);
  assert.equal(verifyBundle(bundle, f.pins).ok, true,
    verifyBundle(bundle, f.pins).problems.join(";"));
  // auditPayload absent by default.
  const plain = new ApprovalGate(f.policy, { checkerKey: f.checker, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent,
    freshStartAck: signFreshStartAck(f.issuer, { v: 1, issuer: f.issuer.name,
      policyHash: f.policy.policyHash, issuedAt: NOW + 500 }) });
  const plainResult = plain.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(plainResult.verdict, "allow");
  assert.ok(!("auditPayload" in plainResult), "auditPayload absent by default");
  // Refusal reasons scrub policy limits / forbid text.
  const forbidden = f.gate.evaluate(f.pay("4500000"), { capabilityChain: f.chain });
  assert.equal(forbidden.reasonCode, "forbidden");
  for (const leak of ["no-huge-pay", "4.00", "4000000"])
    assert.ok(!forbidden.receipt.reason.includes(leak), forbidden.receipt.reason);
  const noForbid = fixture({ forbids: [] });
  const overCap = noForbid.gate.evaluate(noForbid.pay("9000000"),
    { capabilityChain: noForbid.chain });
  assert.equal(overCap.reasonCode, "over_policy_cap");
  assert.ok(!overCap.receipt.reason.includes("5000000"), overCap.receipt.reason);
});

/* ---------------- WYSIWYS ---------------- */

test("WYSIWYS: homoglyph warning, none-vs-absent, human units, bounded rendering", () => {
  const f = fixture();
  const base: Proposal = { agentId: f.agentId, callId: "w-1", tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount: "200000", mint: "Mint", recipient: "PayeeA" };
  const render = (p: Proposal) => approvalRenderingFor({ proposal: p,
    effectiveEffects: ["money"], tier: 2, expiresAt: EVAL + 300_000,
    approver: "ApproverA", policy: f.policy, evidence: [],
    capabilityChainHash: "a".repeat(64), capabilityTierCeiling: 1 });
  const good = render(base);
  assert.ok(good.includes("Amount: 200000 base units = 0.200000 TEST Mint (synthetic)"), good);
  assert.ok(good.includes("Mint: Mint (signed label: TEST Mint (synthetic), 6 decimals)"), good);
  assert.ok(!good.includes("WARNING: recipient"), good);
  // Cyrillic а (U+0430) homoglyph.
  const homo = render({ ...base, recipient: "PаyeeA" });
  assert.ok(homo.includes("WARNING: recipient contains non-ASCII/confusable"), homo);
  assert.ok(homo.includes("U+0430"), homo);
  // Literal "none" vs absent are distinct lines.
  assert.ok(render({ ...base, recipient: "none" })
    .includes('Recipient: "none" (literal string, not absent)'));
  const { recipient: _r, amount: _a, mint: _m, ...absent } = base;
  const absentRender = render(absent as Proposal);
  assert.ok(absentRender.includes("Recipient: (absent"), absentRender);
  assert.ok(absentRender.includes("Amount: (absent"), absentRender);
  assert.ok(absentRender.includes("Mint: (absent"), absentRender);
  // Unknown mint: human value explicitly unknown.
  assert.ok(render({ ...base, mint: "MysteryMint" }).includes("human value UNKNOWN"));
  // Bounded rendering with full-args hash.
  const big = render({ ...base, args: { endpoint: "x".repeat(60_000) } });
  assert.ok(big.length <= 6000, `rendering bounded: ${big.length}`);
  assert.ok(big.includes("Args hash (full args):"), big.slice(-400));
  assert.ok(big.includes("truncated"), big);
});

/* ---------------- Growth ---------------- */

test("growth: refusal receipt rate limit bounds spam; allows still work", () => {
  const f = fixture();
  const gate = new ApprovalGate(f.policy, { checkerKey: f.checker, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent,
    maxNonAllowReceiptsPerHour: 3,
    freshStartAck: signFreshStartAck(f.issuer, { v: 1, issuer: f.issuer.name,
      policyHash: f.policy.policyHash, issuedAt: NOW + 500 }) });
  for (let i = 0; i < 3; i++)
    assert.equal(gate.evaluate(f.pay("100000", { recipient: "Nope" }),
      { capabilityChain: f.chain }).verdict, "refuse");
  assert.equal(gate.receipts.length, 3);
  const limited = gate.evaluate(f.pay("100000", { recipient: "Nope" }),
    { capabilityChain: f.chain });
  assert.equal(limited.verdict, "halt_unknown");
  assert.equal(limited.reasonCode, "refusal_rate_limited");
  assert.equal(limited.receipt.receiptMark, "unsigned-halt");
  assert.equal(gate.receipts.length, 3, "no receipt committed past the bound");
  assert.equal(gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
});

test("growth: default call cap bounds positive-amount call rate inside spend cap", () => {
  const f = fixture();
  for (let i = 0; i < 100; i++)
    assert.equal(f.gate.evaluate(f.pay("10000"), { capabilityChain: f.chain }).verdict,
      "allow", `pay ${i}`);
  const over = f.gate.evaluate(f.pay("10000"), { capabilityChain: f.chain });
  assert.equal(over.verdict, "refuse");
  assert.equal(over.reasonCode, "over_call_cap");
});

/* ---------------- Differential spec ---------------- */

test("differential: README decision spec vs decision.ts (4000 seeded cases)", () => {
  // Spec written from README "Decision spec" table, not from decision.ts.
  const specTier = (x: { effects: string[]; irrev: boolean; regIrrev: boolean;
    amount?: bigint; askFirst?: bigint; autoCeiling: number;
    capPresent: boolean; covers: boolean; ceiling?: number;
    allowReadWithout: boolean }): number => {
    if (x.effects.includes("irreversible_person") || x.irrev || x.regIrrev) return 3;
    if (x.effects.some((e) => ["external_send", "data_release", "permission_change"].includes(e))) return 2;
    if (x.effects.length === 1 && x.effects[0] === "read") {
      if (x.capPresent && x.covers && x.ceiling !== undefined && x.ceiling >= 0) return 0;
      if (!x.capPresent && x.allowReadWithout) return 0;
      return 2;
    }
    const askOk = x.amount === undefined || x.amount === 0n ||
      x.askFirst === undefined || x.amount <= x.askFirst;
    if (askOk && x.capPresent && x.covers && x.ceiling !== undefined &&
        x.ceiling >= 1 && x.autoCeiling >= 1) return 1;
    return 2;
  };
  let seed = 1234567;
  const rand = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const pick = <T,>(xs: T[]): T => xs[Math.floor(rand() * xs.length)];
  const effectSets = [["read"], ["money"], ["write_reversible"], ["external_send"],
    ["irreversible_person"], ["data_release"], ["money", "external_send"], ["read", "money"]];
  for (let i = 0; i < 4000; i++) {
    const effects = pick(effectSets);
    const amount = pick([undefined, 0n, 50n, 100n, 500n]);
    const askFirst = pick([undefined, "100", "1000"]);
    const autoCeiling = pick([0, 1]);
    const capPresent = rand() < 0.7;
    const covers = rand() < 0.7;
    const ceiling = pick([undefined, 0, 1, 2]);
    const allowReadWithout = rand() < 0.3;
    const irrev = rand() < 0.1;
    const regIrrev = rand() < 0.1;
    const policy = { doc: { allowReadWithoutCapability: allowReadWithout },
      rulesByAction: new Map([["act", { action: "act", effects, autoTierCeiling: autoCeiling,
        ...(askFirst ? { askFirstAbove: askFirst } : {}) }]]) } as never;
    const actual = deriveTier({ policy, effects: effects as never, action: "act",
      irreversibleOnPerson: irrev, reg: { irreversibleOnPerson: regIrrev } as never,
      amount, capabilityTierCeiling: ceiling, capabilityPresent: capPresent, covers });
    const expected = specTier({ effects, irrev, regIrrev, amount,
      askFirst: askFirst ? BigInt(askFirst) : undefined, autoCeiling,
      capPresent, covers, ceiling, allowReadWithout });
    assert.equal(actual, expected,
      `tier case ${i}: ${JSON.stringify({ effects, amount: String(amount), askFirst, autoCeiling, capPresent, covers, ceiling, allowReadWithout, irrev, regIrrev })}`);
  }
  // Window rule: counts iff at > now - seconds*1000; no upper bound.
  for (let i = 0; i < 500; i++) {
    const now = EVAL + Math.floor(rand() * 100_000);
    const seconds = pick([60, 3600, 86400]);
    const events = Array.from({ length: 20 }, () => ({
      action: pick(["pay_tool", "read"]), amount: String(Math.floor(rand() * 1000)),
      at: now + Math.floor((rand() - 0.7) * seconds * 2000), callKey: "a:c" }));
    const specSum = events.filter((e) => e.action === "pay_tool" &&
      e.at > now - seconds * 1000).reduce((s, e) => s + BigInt(e.amount), 0n);
    assert.equal(windowSum(events, "pay_tool", seconds, now), specSum);
    assert.equal(windowCount(events, "pay_tool", seconds, now),
      events.filter((e) => e.action === "pay_tool" && e.at > now - seconds * 1000).length);
  }
  // Burn table + call-cap table, all combinations.
  for (const tier of [0, 1, 2, 3] as const)
    for (const cert of [false, true])
      for (const token of [false, true]) {
        const plan = burnPlanForAllow({ tier, certificatePresented: cert,
          approvalTokenPresented: token });
        assert.equal(plan.burnCertificateNonce, cert);
        assert.equal(plan.burnApprovalNonce, tier >= 2 && token);
        assert.equal(plan.burnPresenterNonce, true);
        assert.equal(plan.burnCall, true);
      }
  const rule = (extra: object) => ({ action: "act", effects: ["money"],
    autoTierCeiling: 1, ...extra }) as never;
  assert.deepEqual(callCapFor(rule({ maxCallsPerPeriod: 5, periodSeconds: 60 }), 100n),
    { limit: 5, seconds: 60, isDefault: false });
  assert.deepEqual(callCapFor(rule({ periodSeconds: 86400 }), 100n),
    { limit: 100, seconds: 86400, isDefault: true });
  assert.deepEqual(callCapFor(rule({}), undefined),
    { limit: 100, seconds: 3600, isDefault: true });
  assert.deepEqual(callCapFor(rule({}), 0n),
    { limit: 100, seconds: 3600, isDefault: true });
});
