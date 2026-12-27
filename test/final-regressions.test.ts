import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fixture, NOW, EVAL } from "./fixture.ts";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import { compilePolicyUpdate, type PolicyDoc } from "../src/policy.ts";
import { chainHashOf, mintCapability, type CapabilityDoc } from "../src/capability.ts";
import {
  ApprovalGate, approvalRenderingFor, approvalTokenFor, CLOCK_FLOOR_WARNING_ACK,
  presenterProofFor, signAdmin, signClockFloorCoSignature, signSuccessorReset,
  type Proposal,
} from "../src/gate.ts";
import { makeHeadPin, PLAINTEXT_AUDIT_WARNING } from "../src/neuron.ts";
import { makeBundle, verifyApprovalLog, verifyBundle } from "../src/verify.ts";
import { createGateHandler } from "../src/plugin.ts";
import { InMemoryAuthorityStore, type AuthorityStore } from "../src/store.ts";
import { errorText, hashJson } from "../src/canonical.ts";

/* Final regressions for reverse-audit pass 1 P0 + L1-L7. Each test names
 * the break it closes. Synthetic only, TEST keys. */

function successor(f: ReturnType<typeof fixture>, overrides: Partial<PolicyDoc> = {}) {
  const doc: PolicyDoc = { ...f.doc, version: 2, supersedesHash: f.policy.policyHash, ...overrides };
  const { policy } = compilePolicyUpdate(f.policy, signed(f.issuer, DOMAINS.policy, doc), f.trusted);
  return policy;
}
const evilMessage = () => {
  const o: Record<string, unknown> = {};
  Object.defineProperty(o, "message", { enumerable: true, get() { throw new Error("evil getter"); } });
  return o;
};
const logPins = (f: ReturnType<typeof fixture>, receipts: never[], policy = f.policy) => ({
  pin: makeHeadPin(receipts), pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
  pinnedPolicyHash: policy.policyHash,
});

test("L2: missing/wrong/late/omitted predecessor is construction failure, never silent fresh", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate1.evaluate(f.pay("500000"), { capabilityChain: f.chain }).verdict, "allow");
  assert.equal(gate1.pause(f.admin("pause")).ok, true);
  const succ = successor(f);
  // (a) missing predecessor partition: fresh store, typo'd rotation target.
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker,
    store: new InMemoryAuthorityStore(), now: () => EVAL,
    predecessorPolicyHash: f.policy.policyHash }), /inheritance not proven.*missing/);
  // (b) wrong predecessor: a different initialized partition named.
  const other = fixture();
  const storeB = new InMemoryAuthorityStore({ sharedInstance: true });
  new ApprovalGate(other.policy, { checkerKey: other.checker, store: storeB, now: () => EVAL });
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker, store: storeB,
    now: () => EVAL, predecessorPolicyHash: other.policy.policyHash }),
    /does not match the successor policy supersedesHash/);
  // Omitted predecessor on a successor policy.
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL }),
    /predecessorPolicyHash is required/);
  // Correct inheritance: pause + spend carry; reconstruction is idempotent.
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent, predecessorPolicyHash: f.policy.policyHash });
  assert.equal(gate2.paused, true);
  const gate2again = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent, predecessorPolicyHash: f.policy.policyHash });
  assert.equal(gate2again.paused, true, "already-inherited reconstruction proven, not re-freshed");
  // (c) late inheritance: successor partition used first under a policy
  // with no supersedes, then opened as successor of f.
  const g = fixture();
  const storeC = new InMemoryAuthorityStore({ sharedInstance: true });
  const g1 = new ApprovalGate(g.policy, { checkerKey: g.checker, store: storeC, now: () => EVAL,
    sessionAgentId: g.agentId, sessionKey: g.agent });
  assert.equal(g1.pause(g.admin("pause")).ok, true);
  const succG = successor(g);
  // Simulate late: initialize successor partition directly in the store.
  storeC.transact(succG.policyHash, () => undefined);
  assert.throws(() => new ApprovalGate(succG, { checkerKey: g.checker, store: storeC,
    now: () => EVAL, predecessorPolicyHash: g.policy.policyHash }),
    /already initialized without inheriting/);
  // Late signed reset also refused.
  const resetAck = signSuccessorReset(g.issuer, { v: 1, issuer: g.issuer.name,
    predecessorPolicyHash: g.policy.policyHash, successorPolicyHash: succG.policyHash,
    issuedAt: NOW + 500 });
  assert.throws(() => new ApprovalGate(succG, { checkerKey: g.checker, store: storeC,
    now: () => EVAL, predecessorPolicyHash: g.policy.policyHash, successorResetAck: resetAck }),
    /late reset refused/);
  // Signed reset on a fresh partition works and is idempotent.
  const storeD = new InMemoryAuthorityStore({ sharedInstance: true });
  new ApprovalGate(g.policy, { checkerKey: g.checker, store: storeD, now: () => EVAL });
  const resetGate = new ApprovalGate(succG, { checkerKey: g.checker, store: storeD,
    now: () => EVAL, predecessorPolicyHash: g.policy.policyHash, successorResetAck: resetAck });
  assert.equal(resetGate.paused, false);
  assert.equal(new ApprovalGate(succG, { checkerKey: g.checker, store: storeD,
    now: () => EVAL, predecessorPolicyHash: g.policy.policyHash,
    successorResetAck: resetAck }).paused, false);
});

test("constructor coherence: opts snapshot, L5 pairing, no unsigned flag", () => {
  const f = fixture();
  const evil = generateTestKey("TEST evil checker");
  const opts: Record<string, unknown> = { checkerKey: f.checker, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent };
  const gate = new ApprovalGate(f.policy, opts as never);
  // Mutating opts and the caller's key objects after construction: no effect.
  opts.checkerKey = evil; opts.now = () => NOW + 999_000_000; opts.sessionKey = evil;
  (f.checker as { privateKeyHex: string }).privateKeyHex = evil.privateKeyHex;
  const r = gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "allow");
  assert.equal(r.receipt.completedAt, EVAL, "now snapshot held");
  const check = verifyApprovalLog(gate.receipts, f.policy, logPins(f, gate.receipts as never[]));
  assert.equal(check.ok, true, `receipt verifies under pinned checker: ${check.problems.join(";")}`);
  // L5: sessionExclusive without a session.
  assert.throws(() => new ApprovalGate(f.policy, { checkerKey: generateTestKey("x"),
    sessionExclusive: true } as never), /sessionExclusive requires/);
  // Removed flag + unknown options are construction errors.
  assert.throws(() => new ApprovalGate(f.policy,
    { allowUnsignedReplay: true } as never), /unknown option "allowUnsignedReplay"/);
  assert.throws(() => new ApprovalGate(f.policy, {}), /requires a checker signing key/);
  // Accessor opts refused.
  const accessorOpts: Record<string, unknown> = {};
  Object.defineProperty(accessorOpts, "checkerKey", { enumerable: true, get: () => f.checker });
  assert.throws(() => new ApprovalGate(f.policy, accessorOpts as never), /accessor/);
});

test("unsigned replay is TEST_ONLY, marked, and rejected by default", () => {
  const f = fixture();
  const replay = ApprovalGate.forUnsignedReplay_TEST_ONLY(f.policy, { now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(replay.unsignedTestOnly, true);
  const r = replay.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "allow");
  assert.equal(r.receipt.receiptMark, "unsigned-test");
  assert.equal(r.receipt.signatureHex, "");
  const rejected = verifyApprovalLog(replay.receipts, f.policy,
    logPins(f, replay.receipts as never[]));
  assert.equal(rejected.ok, false);
  assert.ok(rejected.problems.some((p) => p.includes("unsigned-test")), rejected.problems.join(";"));
  const allowed = verifyApprovalLog(replay.receipts, f.policy,
    { ...logPins(f, replay.receipts as never[]), allowUnsignedTestReceipts: true });
  assert.equal(allowed.ok, true, allowed.problems.join(";"));
});

test("receipt privacy: hash-only default, disclosed log + opt-in bundle verify", () => {
  const f = fixture();
  const p = f.pay("2000000", { args: { endpoint: "/secret-endpoint" } });
  const prior = f.gate.exportState();
  const result = f.gate.evaluate(p, f.present(p, 2));
  assert.equal(result.verdict, "allow");
  const receiptJson = JSON.stringify(result.receipt);
  for (const secret of ["PayeeA", "2000000", "/secret-endpoint", "proposal", "approvalToken",
    "capabilityChain", "presenterProof", "certificate\""])
    assert.ok(!receiptJson.includes(secret), `receipt leaks ${secret}: ${receiptJson}`);
  assert.equal(result.receipt.v, 3);
  assert.ok(result.receipt.recipientHash && result.receipt.amountHash);
  // Hash-only log verifies.
  const hashOnly = verifyApprovalLog(f.gate.receipts, f.policy,
    logPins(f, f.gate.receipts as never[]));
  assert.equal(hashOnly.ok, true, hashOnly.problems.join(";"));
  // Disclosed log verifies the semantic second line.
  const disclosed = verifyApprovalLog(f.gate.receipts, f.policy,
    { ...logPins(f, f.gate.receipts as never[]), disclosedPayloads: [result.auditPayload] });
  assert.equal(disclosed.ok, true, disclosed.problems.join(";"));
  // Wrong disclosed payload fails hash check.
  const wrong = structuredClone(result.auditPayload)!;
  wrong.proposal = { ...wrong.proposal, amount: "1" };
  assert.equal(verifyApprovalLog(f.gate.receipts, f.policy,
    { ...logPins(f, f.gate.receipts as never[]), disclosedPayloads: [wrong] }).ok, false);
  // Bundle: explicit opt-in + warning required.
  assert.throws(() => makeBundle({ signedPolicy: f.signedPolicy, evaluatedAt: EVAL,
    result } as never), /disclosePlaintext: true/);
  const bundle = makeBundle({ signedPolicy: f.signedPolicy, evaluatedAt: EVAL, result,
    disclosePlaintext: true, ...prior });
  assert.equal(bundle.plaintextWarning, PLAINTEXT_AUDIT_WARNING);
  assert.equal(verifyBundle(bundle, f.pins).ok, true, verifyBundle(bundle, f.pins).problems.join(";"));
  assert.equal(verifyBundle({ ...bundle, plaintextWarning: "x" }, f.pins).ok, false);
  const { plaintextWarning, ...noWarning } = bundle;
  void plaintextWarning;
  assert.equal(verifyBundle(noWarning, f.pins).ok, false);
  // Refusal reasons must not leak plaintext into hash-only receipts.
  const refused = f.gate.evaluate(f.pay("100000", { recipient: "SecretPayeeZ" }),
    { capabilityChain: f.chain });
  assert.equal(refused.reasonCode, "recipient_not_allowed");
  assert.ok(!JSON.stringify(refused.receipt).includes("SecretPayeeZ"));
  // priorState strict schema: extra field refused (round3 observe).
  assert.equal(verifyBundle({ ...bundle,
    priorState: { ...bundle.priorState, tampered: 1 } } as never, f.pins).ok, false);
});

test("L1/L6/L7: hostile throwables, getter pins, malformed initialState never throw", () => {
  assert.equal(errorText(evilMessage()), "unknown error (hostile message accessor)");
  assert.equal(errorText(new Error("boom")), "boom");
  assert.equal(errorText(Symbol("x")), "unknown error");
  const f = fixture();
  // Plugin onReceipt/onAllowSnapshot evil throw: allow stands, errors collected.
  const handler = createGateHandler(f.gate, { agentIdHex: f.agentId, agentKey: f.agent,
    capabilityChain: f.chain, now: () => EVAL,
    tools: { paid_api: { action: "pay_tool", effect: "money", amountArg: "amount",
      recipientArg: "recipient", mint: "Mint" } },
    onReceipt: () => { throw evilMessage(); },
    onAllowSnapshot: () => { throw evilMessage(); } });
  const decision = handler({ agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "evil-1", args: { amount: "100000", recipient: "PayeeA" } });
  assert.equal(decision.allow, true, "evil callback cannot veto after commit");
  assert.equal(decision.callbackErrors.length, 2);
  // Pre-commit evil throw: veto, no throw out of handler.
  const handler2 = createGateHandler(f.gate, { agentIdHex: f.agentId, agentKey: f.agent,
    now: () => EVAL, capabilityChainFor: () => { throw evilMessage(); } });
  const veto = handler2({ agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "evil-2", args: { amount: "100000", recipient: "PayeeA" } });
  assert.equal(veto.allow, false);
  // Evil store: evaluate halts, admin not-ok, neither throws.
  const evilStore: AuthorityStore = { label: "evil", shared: false,
    transact: () => { throw evilMessage(); },
    snapshot: () => { throw evilMessage(); },
    inheritState: () => { throw evilMessage(); },
    listPartitions: () => [],
    claimSuccessor: () => { throw evilMessage(); } };
  const gate = new ApprovalGate(f.policy, { checkerKey: f.checker, store: evilStore,
    now: () => EVAL, sessionAgentId: f.agentId, sessionKey: f.agent });
  const r = gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "halt_unknown");
  assert.equal(gate.pause(f.admin("pause")).ok, false);
  // Verifier getter pins / malformed initialState.
  const getterPins: Record<string, unknown> = {};
  Object.defineProperty(getterPins, "pin", { enumerable: true, get() { throw evilMessage(); } });
  assert.equal(verifyApprovalLog([], f.policy, getterPins as never).ok, false);
  for (const bad of [{ nonces: 42 }, "evil", { spendEvents: [{ action: 1 }] },
    { highWaterMs: "x" }, { unknownField: [] }, { prevReceiptHash: "zz" }]) {
    const check = verifyApprovalLog(f.gate.receipts, f.policy,
      { ...logPins(f, f.gate.receipts as never[]), initialState: bad } as never);
    assert.equal(check.ok, false, `initialState ${JSON.stringify(bad)} must be not-ok`);
  }
  const getterBundlePins: Record<string, unknown> = {};
  Object.defineProperty(getterBundlePins, "trustedIssuers",
    { enumerable: true, get() { throw evilMessage(); } });
  assert.equal(verifyBundle({}, getterBundlePins as never).ok, false);
  // Malformed clock halts, never falls back.
  for (const badNow of [() => { throw evilMessage(); }, () => "123" as never,
    () => NaN, () => 1.5]) {
    const g = fixture({}, { now: badNow as never });
    const rr = g.gate.evaluate(g.pay("100000"), { capabilityChain: g.chain });
    assert.equal(rr.verdict, "halt_unknown");
    assert.equal(rr.reasonCode, "clock_invalid");
  }
});

test("L3 admin monotonic clock + L4 revoked approver loses admin", () => {
  let now = EVAL;
  const f = fixture({}, { now: () => now });
  assert.equal(f.gate.pause(f.admin("pause")).ok, true);
  const unpause = signAdmin(f.issuer, { v: 1, action: "unpause", target: null,
    policyHash: f.policy.policyHash, nonce: "unpause-1",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 60_000 });
  now = EVAL + 300_000;
  assert.equal(f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).reasonCode, "paused");
  now = EVAL + 1000; // rollback: expired unpause must not resurrect
  assert.equal(f.gate.unpauseRuntime(unpause).ok, false);
  assert.equal(f.gate.paused, true);
  // L4: approver admin works before revocation, not after.
  const g = fixture();
  const approverPause = (nonce: string) => signAdmin(g.approver, { v: 1, action: "pause",
    target: null, policyHash: g.policy.policyHash, nonce,
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(g.gate.pause(approverPause("ap-1")).ok, true);
  assert.equal(g.gate.revokeApprover("ApproverA", g.admin("revoke_approver", "ApproverA")).ok, true);
  assert.equal(g.gate.pause(approverPause("ap-2")).ok, false, "revoked approver cannot pause");
  const revokeCap = signAdmin(g.approver, { v: 1, action: "revoke_capability", target: "cap1",
    policyHash: g.policy.policyHash, nonce: "ap-3",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(g.gate.revokeCapability("cap1", revokeCap).ok, false,
    "revoked approver cannot revoke capabilities");
});

test("WYSIWYS: rendering binds recipient/amount/effect/expiry; mismatch refuses", () => {
  const f = fixture();
  const p: Proposal = { agentId: f.agentId, callId: "wys-1", tool: "messenger",
    action: "send_message", effect: "irreversible_person",
    args: { to: "person-x", text: "final notice" }, recipient: "person-x",
    irreversibleOnPerson: true };
  const rendering = approvalRenderingFor({ proposal: p,
    effectiveEffects: ["external_send", "irreversible_person"], tier: 3,
    expiresAt: EVAL + 300_000, approver: "ApproverA", policy: f.policy,
    evidence: [f.memoryEvidence()],
    capabilityChainHash: chainHashOf(f.chain), capabilityTierCeiling: 1 });
  for (const line of ["Recipient: person-x", "Effect: irreversible_person",
    "Arg text: \"final notice\"", "Expires: ", "Approver: ApproverA",
    `Policy hash: ${f.policy.policyHash}`, "Evidence: memory:",
    "Capability chain hash: "])
    assert.ok(rendering.includes(line), rendering);
  const presented = f.present(p, 3, { evidence: [f.memoryEvidence()] });
  const r = f.gate.evaluate(p, presented);
  assert.equal(r.verdict, "allow");
  assert.equal(r.receipt.approvalRenderingHash, hashJson({ rendering }));
  assert.equal(presented.approvalToken.doc.rendering, rendering);
  // Token whose rendering shows a different recipient than the payload.
  const p2 = { ...p, callId: "wys-2" };
  const badToken = approvalTokenFor(f.approver, { approver: "ApproverA", proposal: p2,
    policy: f.policy, capabilityChain: f.chain, evidence: [f.memoryEvidence()], tier: 3,
    nonce: "wys-bad", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000,
    extra: { rendering: rendering.replace("person-x", "person-y") } });
  const r2 = f.gate.evaluate(p2, { capabilityChain: f.chain, evidence: [f.memoryEvidence()],
    certificate: f.certificateFor(p2, 3, { evidence: [f.memoryEvidence()] }),
    approvalToken: badToken, presenterProof: f.proofFor(p2) });
  assert.equal(r2.verdict, "refuse");
  assert.equal(r2.reasonCode, "approval_rendering");
});

test("state bounds: spend/nonce pruning with safe retention; call ids retained; log verifies", () => {
  let now = EVAL;
  const f = fixture({}, { now: () => now });
  const gate = new ApprovalGate(f.policy, { checkerKey: f.checker, now: () => now,
    sessionAgentId: f.agentId, sessionKey: f.agent, maxFutureSkewMs: 10 * 86_400_000,
    includeAuditPayload: true });
  const payloads: unknown[] = [];
  const r1 = gate.evaluate(f.pay("500000"), { capabilityChain: f.chain });
  assert.equal(r1.verdict, "allow"); payloads.push(r1.auditPayload);
  now = EVAL + 2 * 86_400_000; // beyond period window + nonce retention
  // Pruning retention is floor-bounded (M1): nothing prunes until a
  // dual-signed checkpoint (issuer + approver, warning ack; RA pass3
  // N1) attests the clock sane through now, advancing the floor.
  const checkpoint = signAdmin(f.issuer, { v: 1, action: "clock_checkpoint",
    target: String(now), policyHash: f.policy.policyHash, nonce: "ckpt-1",
    issuedAt: now - 1000, expiresAt: now + 300_000,
    warningAck: CLOCK_FLOOR_WARNING_ACK });
  const checkpointCo = signClockFloorCoSignature(f.approver, { v: 1,
    action: "clock_checkpoint_cosign", approver: "ApproverA",
    policyHash: f.policy.policyHash, target: String(now), adminNonce: "ckpt-1",
    warningAck: CLOCK_FLOOR_WARNING_ACK,
    issuedAt: now - 1000, expiresAt: now + 300_000 });
  assert.equal(gate.checkpointClock(now, checkpoint, checkpointCo).ok, true);
  // Policy/capability expired by then; use a fresh read-shaped halt to
  // trigger pruning inside a decision transaction.
  const r2 = gate.evaluate(f.read(), { capabilityChain: f.chain });
  payloads.push(r2.auditPayload);
  const state = gate.exportState();
  assert.equal(r2.verdict, "halt_unknown", "policy expired at +2d; pruning still runs in the transaction");
  assert.equal(state.priorSpendEvents.length, 0, "old spend event pruned past its window");
  assert.equal(state.priorState.spentPresenterNonces.length, 0, "old presenter nonce pruned past retention");
  assert.equal(state.priorState.spentCalls.length, 1, "call ids retained for policy lifetime");
  assert.ok((r2.receipt.prunedSpendCommitments ?? []).length >= 1, "pruning signalled in receipt");
  assert.ok((r2.receipt.prunedBurnHashes ?? []).length >= 1);
  const check = verifyApprovalLog(gate.receipts, f.policy,
    { ...logPins(f, gate.receipts as never[]), disclosedPayloads: payloads as never });
  assert.equal(check.ok, true, check.problems.join(";"));
  // Arg size bound.
  const big = fixture();
  const rb = big.gate.evaluate(big.read({ args: { q: "x".repeat(70_000) } }),
    { capabilityChain: big.chain });
  assert.equal(rb.verdict, "halt_unknown");
});

test("receipt pruning via checkpoint + issuer admin; suffix verifies", () => {
  const f = fixture();
  const payloads: unknown[] = [];
  for (let i = 0; i < 3; i++) {
    const r = f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
    assert.equal(r.verdict, "allow"); payloads.push(r.auditPayload);
  }
  const checkpoint = f.gate.exportCheckpoint();
  const archived = f.gate.receipts;
  assert.equal(verifyApprovalLog(archived, f.policy,
    logPins(f, archived as never[])).ok, true);
  // Approver cannot prune; issuer can, through the checkpoint head.
  const approverPrune = signAdmin(f.approver, { v: 1, action: "prune_receipts",
    target: checkpoint.headHash, policyHash: f.policy.policyHash, nonce: "prune-ap",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.pruneReceiptsThrough(checkpoint.headHash, approverPrune).ok, false);
  const issuerPrune = signAdmin(f.issuer, { v: 1, action: "prune_receipts",
    target: checkpoint.headHash, policyHash: f.policy.policyHash, nonce: "prune-1",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.pruneReceiptsThrough(checkpoint.headHash, issuerPrune).ok, true);
  assert.equal(f.gate.receipts.length, 0);
  const suffixPayloads: unknown[] = [];
  for (let i = 0; i < 2; i++) {
    const r = f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
    assert.equal(r.verdict, "allow"); suffixPayloads.push(r.auditPayload);
  }
  const suffix = f.gate.receipts;
  const check = verifyApprovalLog(suffix, f.policy, {
    ...logPins(f, suffix as never[]),
    initialState: checkpoint.initialState, disclosedPayloads: suffixPayloads as never });
  assert.equal(check.ok, true, check.problems.join(";"));
  // Unknown head hash prunes nothing.
  const badPrune = signAdmin(f.issuer, { v: 1, action: "prune_receipts",
    target: "f".repeat(64), policyHash: f.policy.policyHash, nonce: "prune-2",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.pruneReceiptsThrough("f".repeat(64), badPrune).ok, false);
  assert.equal(f.gate.receipts.length, 2);
});

test("future-clock poisoning bound + issuer clock_recovery", () => {
  let now = EVAL;
  const f = fixture({}, { now: () => now });
  const payloads: unknown[] = [];
  const r1 = f.gate.evaluate(f.pay("500000"), { capabilityChain: f.chain });
  assert.equal(r1.verdict, "allow"); payloads.push(r1.auditPayload);
  now = EVAL + 2 * 3600_000; // beyond default 1h skew bound
  const poisoned = f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(poisoned.verdict, "halt_unknown");
  assert.equal(poisoned.reasonCode, "clock_future_skew");
  assert.equal(poisoned.receipt.completedAt, EVAL, "high-water not advanced by poisoned clock");
  payloads.push(poisoned.auditPayload);
  now = EVAL + 1000;
  const r2 = f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r2.verdict, "allow", "gate recovers when clock returns, no permanent poison");
  payloads.push(r2.auditPayload);
  // Within-skew poison, then issuer recovery back.
  now = EVAL + 1800_000;
  const r3 = f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  payloads.push(r3.auditPayload);
  now = EVAL + 2000;
  const approverRecovery = signAdmin(f.approver, { v: 1, action: "clock_recovery",
    target: String(EVAL + 2000), policyHash: f.policy.policyHash, nonce: "clk-ap",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.recoverClock(EVAL + 2000, approverRecovery).ok, false,
    "clock recovery is issuer-only");
  const recovery = signAdmin(f.issuer, { v: 1, action: "clock_recovery",
    target: String(EVAL + 2000), policyHash: f.policy.policyHash, nonce: "clk-1",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.recoverClock(EVAL + 2000, recovery).ok, true);
  const r4 = f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r4.verdict, "allow");
  assert.ok(r4.receipt.clockRecovery, "recovery signalled in next receipt");
  payloads.push(r4.auditPayload);
  const check = verifyApprovalLog(f.gate.receipts, f.policy,
    { ...logPins(f, f.gate.receipts as never[]), disclosedPayloads: payloads as never });
  assert.equal(check.ok, true, check.problems.join(";"));
});

test("grep gate: no dot-message dereference anywhere in src", () => {
  const srcDir = new URL("../src/", import.meta.url);
  for (const name of readdirSync(srcDir)) {
    if (!name.endsWith(".ts")) continue;
    const text = readFileSync(new URL(name, srcDir), "utf8");
    assert.ok(!/\.message\b/.test(text), `${name} dereferences .message; use errorText`);
    assert.ok(!text.includes("allowUnsignedReplay:") && !text.includes("allowUnsignedReplay?"),
      `${name} reintroduces the unsigned flag`);
  }
});

test("successor log verifies with exportInitialState shape", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate1.evaluate(f.pay("500000"), { capabilityChain: f.chain }).verdict, "allow");
  const succ = successor(f);
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent, predecessorPolicyHash: f.policy.policyHash });
  const initialState = gate2.exportInitialState();
  const capDoc: CapabilityDoc = { ...f.capDoc, id: "cap-succ2", policyHash: succ.policyHash };
  const chain = [mintCapability(f.issuer, capDoc, { policy: succ })];
  assert.equal(gate2.evaluate(f.pay("100000"), { capabilityChain: chain }).verdict, "allow");
  const check = verifyApprovalLog(gate2.receipts, succ,
    { ...logPins(f, gate2.receipts as never[], succ), initialState });
  assert.equal(check.ok, true, check.problems.join(";"));
  void presenterProofFor;
});

test("successor bundle replay + file-store successor proof", async () => {
  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { FileAuthorityStore } = await import("../src/store.ts");
  const f = fixture();
  const dir = mkdtempSync(join(tmpdir(), "neuron-final-"));
  const path = join(dir, "state.json");
  const stateKey = generateTestKey("TEST store state");
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker,
    store: new FileAuthorityStore(path, { stateKey }), now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate1.pause(f.admin("pause")).ok, true);
  const succ = successor(f);
  // Missing predecessor in a different file store: construction failure.
  assert.throws(() => new ApprovalGate(succ, { checkerKey: f.checker,
    store: new FileAuthorityStore(join(dir, "other.json"), { stateKey }),
    now: () => EVAL, predecessorPolicyHash: f.policy.policyHash }), /inheritance not proven/);
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker,
    store: new FileAuthorityStore(path, { stateKey }), now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent, includeAuditPayload: true,
    predecessorPolicyHash: f.policy.policyHash });
  assert.equal(gate2.paused, true, "pause inherited through file store");
  const unpause = signAdmin(f.issuer, { v: 1, action: "unpause", target: null,
    policyHash: succ.policyHash, nonce: "unpause-final",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(gate2.unpauseRuntime(unpause).ok, true);
  const capDoc: CapabilityDoc = { ...f.capDoc, id: "cap-succ3", policyHash: succ.policyHash };
  const chain = [mintCapability(f.issuer, capDoc, { policy: succ })];
  const prior = gate2.exportState();
  const result = gate2.evaluate(f.pay("100000"), { capabilityChain: chain });
  assert.equal(result.verdict, "allow");
  const succDoc: PolicyDoc = { ...f.doc, version: 2, supersedesHash: f.policy.policyHash };
  const bundle = makeBundle({ signedPolicy: signed(f.issuer, DOMAINS.policy, succDoc),
    evaluatedAt: EVAL, result, disclosePlaintext: true, ...prior });
  const check = verifyBundle(bundle, { trustedIssuers: f.trusted,
    pinnedPolicyHash: succ.policyHash, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex });
  assert.equal(check.ok, true, check.problems.join(";"));
});
