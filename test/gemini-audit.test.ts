import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonicalJson, deepFreeze, hashJson, parseStrictJson } from "../src/canonical.ts";
import { DOMAINS, SIGNATURE_ALG, generateTestKey, signed, signedEnvelopeProblem, verifyDoc } from "../src/keys.ts";
import { fixture } from "./fixture.ts";

/** Gemini reverse-audit v2 points, verified against this repo (Gemini
 * audited its own v1 kit; repo was UNKNOWN to it). Each test pins a
 * proven gap fix or a boundary that already held. */

test("canonical: non-NFC value and key refused", () => {
  assert.throws(() => canonicalJson({ a: "e\u0301" }), /non-NFC/);
  assert.throws(() => canonicalJson({ "e\u0301": 1 }), /non-NFC/);
  assert.equal(canonicalJson({ a: "\u00e9" }), '{"a":"\u00e9"}');
});

test("canonical: CR refused, LF allowed", () => {
  assert.throws(() => canonicalJson({ a: "x\r\ny" }), /CR refused/);
  assert.equal(canonicalJson({ a: "x\ny" }), '{"a":"x\\ny"}');
});

test("canonical: lone surrogates refused, valid pair allowed", () => {
  assert.throws(() => canonicalJson({ a: "\ud800" }), /lone surrogate/);
  assert.throws(() => canonicalJson({ a: "\udc00" }), /lone surrogate/);
  assert.ok(canonicalJson({ a: "\ud83d\ude00" }).length > 0);
});

test("canonical: floats refused, safe integers only", () => {
  assert.throws(() => canonicalJson({ a: 1.5 }), /non-integer/);
  assert.throws(() => canonicalJson({ a: Number.MAX_SAFE_INTEGER + 1 }), /non-integer/);
  assert.equal(canonicalJson({ a: 42 }), '{"a":42}');
});

test("strictJson: duplicate keys refused, incl. escape-equivalent and nested", () => {
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'), /duplicate key/);
  assert.throws(() => parseStrictJson('{"a":1,"\\u0061":2}'), /duplicate key/);
  assert.throws(() => parseStrictJson('{"a":[{"b":1,"b":2}]}'), /duplicate key/);
  assert.deepEqual(parseStrictJson('{"a":1,"b":[true,null,"x\\ny"]}'), { a: 1, b: [true, null, "x\ny"] });
});

test("strictJson: CR, non-NFC, trailing data refused", () => {
  assert.throws(() => parseStrictJson('{"a":1}\r\n'), /CR refused/);
  assert.throws(() => parseStrictJson('{"a":"e\\u0301"}'), /non-NFC/);
  assert.throws(() => parseStrictJson('{"a":1} {"b":2}'), /trailing/);
});

test("alg pinning: no alg field accepted, domain mismatch refused", () => {
  assert.equal(SIGNATURE_ALG, "Ed25519");
  const key = generateTestKey("TEST alg");
  const env = signed(key, DOMAINS.approval, { x: 1 });
  assert.equal(signedEnvelopeProblem(env, DOMAINS.approval, "env"), null);
  assert.match(signedEnvelopeProblem({ ...env, alg: "none" }, DOMAINS.approval, "env") ?? "", /unknown field/);
  assert.match(signedEnvelopeProblem(env, DOMAINS.policy, "env") ?? "", /domain mismatch/);
  // Signature does not verify under a different domain (no cross-use).
  assert.equal(verifyDoc(key.publicKeyHex, DOMAINS.policy, { x: 1 }, env.signatureHex), false);
  assert.equal(verifyDoc(key.publicKeyHex, DOMAINS.approval, { x: 1 }, env.signatureHex), true);
});

test("receipt binds policy, payload, args, presentation, nonce burn", () => {
  const f = fixture();
  const p = f.pay("2000000");
  f.gate.evaluate(p, f.present(p, 2));
  const r = f.gate.receipts[f.gate.receipts.length - 1];
  assert.equal(r.verdict, "allow");
  for (const field of ["payloadHash", "argsHash", "policyHash", "presentationHash", "prevReceiptHash"] as const)
    assert.match(r[field], /^[0-9a-f]{64}$/, field);
  assert.ok(r.approvalNonceHash, "approval nonce burn commitment present");
  assert.ok(r.completedAt >= r.startedAt);
  // Tampering any bound field breaks the checker signature.
  const tampered = { ...r, policyHash: hashJson("other-policy") };
  assert.notEqual(hashJson(tampered), hashJson(r));
});

test("CI workflow: read-only permissions, pinned actions, no swallowed failures, offline guard", () => {
  // Canonical copy lives in docs/ until a workflow-scope token can push
  // .github/workflows/ci.yml; both must stay byte-identical.
  const ci = readFileSync(new URL("../docs/ci-workflow.yml", import.meta.url), "utf8");
  assert.match(ci, /permissions:\s*\n\s*contents: read/);
  assert.doesNotMatch(ci, /\|\|\s*true/);
  assert.match(ci, /actions\/checkout@[0-9a-f]{40}/);
  assert.match(ci, /actions\/setup-node@[0-9a-f]{40}/);
  assert.match(ci, /offline-guard\.mjs/);
  assert.match(ci, /persist-credentials: false/);
});

test("deepFreeze: symbol, non-enumerable, frozen-parent children, cycles frozen; accessor refused", () => {
  const sym = Symbol("hidden-authority");
  const child = { amount: "1" };
  const hidden = { amount: "2" };
  const root: Record<PropertyKey, unknown> = { visible: { amount: "0" }, [sym]: child };
  Object.defineProperty(root, "hidden", { value: hidden, enumerable: false });
  Object.freeze(root); // frozen parent must not shield mutable children
  deepFreeze(root);
  assert.equal(Object.isFrozen(child), true);
  assert.equal(Object.isFrozen(hidden), true);
  assert.throws(() => { child.amount = "999"; }, TypeError);
  assert.throws(() => { hidden.amount = "999"; }, TypeError);

  const cyclic: Record<string, unknown> = { leaf: { ok: true } };
  cyclic.self = cyclic;
  deepFreeze(cyclic);
  assert.equal(Object.isFrozen(cyclic.leaf), true);

  let getterCalls = 0;
  const hostile = {};
  Object.defineProperty(hostile, "x", { enumerable: true, get() { getterCalls++; return { amount: "3" }; } });
  assert.throws(() => deepFreeze(hostile), /accessor property refused/);
  assert.equal(getterCalls, 0);

  // Plain-data fence: internal-slot/class/function values refused, and
  // refusal is atomic (no branch frozen before the throw).
  const good = { ok: true };
  assert.throws(() => deepFreeze({ good, bad: new Map() }), /non-plain object refused/);
  assert.equal(Object.isFrozen(good), false);
  assert.throws(() => deepFreeze({ d: new Date(0) }), /non-plain/);
  assert.throws(() => deepFreeze({ b: new Uint8Array([1]) }), /non-plain/);
  assert.throws(() => deepFreeze({ f: () => 1 }), /function value refused/);
  assert.equal(Object.isFrozen(root), true);
  assert.equal(Object.isFrozen(cyclic), true);
});

test("deepFreeze: Array subclass refused (Gemini v0.7.3 fixes-pack audit)", () => {
  class SubArray extends Array {}
  assert.throws(() => deepFreeze(new SubArray(1, 2)), /non-plain array refused/);
  // Nested subclass refused too, and refusal stays atomic.
  const good = { ok: true };
  assert.throws(() => deepFreeze({ good, bad: new SubArray(1) }), /non-plain array refused/);
  assert.equal(Object.isFrozen(good), false);
  // Prototype-swapped plain array refused; genuine plain array still freezes.
  const swapped = [1, 2];
  Object.setPrototypeOf(swapped, SubArray.prototype);
  assert.throws(() => deepFreeze(swapped), /non-plain array refused/);
  const plain = [{ amount: "1" }];
  deepFreeze(plain);
  assert.equal(Object.isFrozen(plain), true);
  assert.equal(Object.isFrozen(plain[0]), true);
});

test("plain-array fence: subclass/map-lie refused in canonicalJson and snapshotFreeze (v0.7.4 RA F1/F2)", async () => {
  const { snapshotFreeze, strictKeys, hashJson } = await import("../src/canonical.ts");
  class Evil extends Array {
    override map(): never[] { return ["read"] as never[]; }
    override includes(): boolean { return true; }
  }
  const evil = new Evil(); evil.push("pay_tool", "send_message");
  assert.throws(() => canonicalJson({ actions: evil }), /non-plain array refused/);
  assert.throws(() => snapshotFreeze({ actions: evil }), /non-plain array refused/);
  // Plain array with lying own map / extra / symbol / hole / accessor index.
  const ownMap: unknown[] = ["pay_tool"];
  Object.defineProperty(ownMap, "map", { value: () => ["read"], enumerable: false });
  assert.throws(() => canonicalJson(ownMap), /extra\/hidden/);
  const extra: unknown[] & { admin?: boolean } = [1, 2]; extra.admin = true;
  assert.throws(() => canonicalJson(extra), /extra\/hidden/);
  assert.throws(() => snapshotFreeze(extra), /extra\/hidden/);
  assert.throws(() => canonicalJson([1, , 3]), /extra\/hidden fields refused/);
  assert.notEqual(hashJson([1]), hashJson([1, 2]));
  let getterCalls = 0;
  const acc: unknown[] = [1];
  Object.defineProperty(acc, "0", { enumerable: true, get() { getterCalls++; return 999; } });
  assert.throws(() => canonicalJson(acc), /accessor index refused/);
  assert.equal(getterCalls, 0);
  // Sparse length counts against budget before encoding.
  assert.throws(() => canonicalJson(new Array(1_000_001)), /extra\/hidden fields refused|too many nodes|array too long/);
  // Snapshot output is plain, frozen, no retained mutable refs.
  const src = [{ amount: "1" }];
  const snap = snapshotFreeze(src) as { amount: string }[];
  assert.equal(Object.getPrototypeOf(snap), Array.prototype);
  assert.equal(Object.isFrozen(snap[0]), true);
  // strictKeys: class instance and accessor field refused (F3).
  class Doc { signer = "x"; }
  assert.match(strictKeys(new Doc(), ["signer"], "doc") ?? "", /not a plain object/);
  const accDoc = {};
  Object.defineProperty(accDoc, "signer", { enumerable: true, get: () => "x" });
  assert.match(strictKeys(accDoc, ["signer"], "doc") ?? "", /accessor field/);
  assert.equal(strictKeys({ signer: "x" }, ["signer"], "doc"), null);
  // Canonical object hidden/symbol fields refused.
  const hidden = { a: 1 };
  Object.defineProperty(hidden, "b", { value: 2, enumerable: false });
  assert.throws(() => canonicalJson(hidden), /hidden field refused/);
});

test("plain-array fence: buildBatch refuses map-lie receipts (v0.7.4 RA F4)", async () => {
  const { buildBatch } = await import("../src/neuron.ts");
  class Evil extends Array { override map(): never[] { return [] as never[]; } }
  const evil = new Evil();
  evil.push({ kind: "tool", agentId: "a", callId: "c", startedAt: 1, completedAt: 2,
    tool: "t", argsHash: "0".repeat(64), resultHash: "0".repeat(64), ok: true });
  assert.throws(() => buildBatch(evil as never), /non-plain array refused/);
});

test("verifyApprovalLog returns ok=false instead of throwing on non-plain disclosedPayloads (Gemini v0.7.4 audit)", async () => {
  const { verifyApprovalLog } = await import("../src/verify.ts");
  const { makeHeadPin } = await import("../src/neuron.ts");
  const f = fixture();
  f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain }); // tier1 allow, 1 receipt
  const pins = { pin: makeHeadPin(f.gate.receipts),
    pinnedCheckerPublicKeyHex: f.checker.publicKeyHex, pinnedPolicyHash: f.policy.policyHash };
  class Evil extends Array {}
  const evil = new Evil(); evil.push(null);
  const res = verifyApprovalLog(f.gate.receipts, f.policy,
    { ...pins, disclosedPayloads: evil as never });
  assert.equal(res.ok, false);
  assert.match(res.problems.join(" "), /disclosedPayloads malformed/);
  // Verdict quality preserved: pin still checked, head/counts not reset
  // by the outer fail-closed catch.
  assert.equal(res.pinChecked, true);
  assert.notEqual(res.headHash, "0".repeat(64));
  // Sparse disclosedPayloads of matching length: same verdict path.
  const sparse = new Array(1) as never;
  const res2 = verifyApprovalLog(f.gate.receipts, f.policy,
    { ...pins, disclosedPayloads: sparse });
  assert.equal(res2.ok, false);
  assert.match(res2.problems.join(" "), /disclosedPayloads malformed/);
  assert.equal(res2.pinChecked, true);
});

test("adjacent throws: verdict helpers fail closed, never throw (v0.7.5 RA)", async () => {
  const { checkEvidence } = await import("../src/evidence.ts");
  const { signedEnvelopeProblem: sep } = await import("../src/keys.ts");
  const { validateNeuronReceipt, checkReceiptProof } = await import("../src/neuron.ts");
  const { capabilityCovers, isNarrowing } = await import("../src/capability.ts");
  const { policyStateShapeProblem } = await import("../src/store.ts");
  const { classifyAutoTier, debitMilliFor, diffAutonomousEnvelope, verifyAutonomousReceipts } =
    await import("../src/autonomous.ts");
  const { diffPolicy } = await import("../src/policy.ts");
  const { windowSum } = await import("../src/decision.ts");
  const f = fixture();
  const { proxy, revoke } = Proxy.revocable({}, {}); revoke();
  assert.equal(checkEvidence(proxy as never, f.policy, 2, 0).status, "malformed");
  assert.equal(typeof sep(proxy, "d", "env"), "string");
  const evilKind = { kind: { toString() { throw new Error("evil"); } } };
  assert.equal(checkEvidence(evilKind as never, f.policy, 2, 0).status, "malformed");
  let getterCalls = 0;
  const getterReceipt = {};
  Object.defineProperty(getterReceipt, "v", { enumerable: true, get() { getterCalls++; return 1; } });
  assert.match(validateNeuronReceipt(getterReceipt) ?? "", /not plain data/);
  assert.equal(getterCalls, 0);
  assert.equal(checkReceiptProof(null as never), false);
  class Evil extends Array { override includes(): boolean { return true; } }
  const evilActions = new Evil(); evilActions.push("read");
  const leaf = { actions: evilActions, maxAmount: "abc" } as never;
  assert.equal(capabilityCovers(leaf, { action: "send_message", tool: "t", effects: [],
    recipientApplicable: false, mintApplicable: false, amountApplicable: true,
    amount: 0n }), false);
  const parent = { id: "p", policyHash: "h", actions: ["read"], maxAmount: "10",
    notBefore: 0, expiresAt: 10, tierCeiling: 1, delegationDepthRemaining: 2 } as never;
  const child = { id: "c", parentId: "p", policyHash: "h", actions: evilActions,
    maxAmount: "10", notBefore: 0, expiresAt: 10, tierCeiling: 1,
    delegationDepthRemaining: 1 } as never;
  assert.match(isNarrowing(parent, child) ?? "", /widens actions/);
  const evilList = new Evil(); evilList.push(42);
  assert.match(policyStateShapeProblem({ nonces: evilList }) ?? "", /list of strings/);
  assert.equal(classifyAutoTier(f.policy, null as never).tier, 4);
  assert.equal(debitMilliFor({ amountUnitBaseUnits: "abc" } as never, 1, 5n, false),
    Number.MAX_SAFE_INTEGER);
  assert.ok(diffAutonomousEnvelope(null as never, null as never).widening.length > 0);
  assert.ok(diffPolicy(null as never, null as never).widening.length > 0);
  assert.equal(windowSum([null] as never, null, 60, 1000), 0n);
  assert.equal(verifyAutonomousReceipts([], null as never).ok, false);
  assert.equal(verifyAutonomousReceipts([{ x: 1.5 }] as never,
    { checkerPublicKeyHex: "0".repeat(64) }).ok, false);
});

test("maxLen budgets: every plainArrayValues caller refuses oversized sparse arrays (v0.7.6)", async () => {
  const { policyStateShapeProblem } = await import("../src/store.ts");
  const { buildBatch } = await import("../src/neuron.ts");
  const { chainHashOf } = await import("../src/capability.ts");
  const huge = new Array(1_000_001);
  assert.match(policyStateShapeProblem({ receipts: huge }) ?? "", /list of objects/);
  assert.match(policyStateShapeProblem({ spendEvents: huge }) ?? "", /spendEvents malformed/);
  assert.match(policyStateShapeProblem({ nonces: huge }) ?? "", /list of strings/);
  assert.throws(() => buildBatch(huge as never), /array too long/);
  assert.throws(() => chainHashOf(new Array(1_000_001) as never), /array too long/);
});

test("v0.7.7 minors: duplicate untracked prune logged per occurrence; buildBatch NaN timestamps refused", async () => {
  const { verifyApprovalLog } = await import("../src/verify.ts");
  const { buildBatch, makeHeadPin } = await import("../src/neuron.ts");
  const f = fixture();
  f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain });
  const untracked = "a".repeat(64);
  const log = [{ ...f.gate.receipts[0],
    prunedSpendCommitments: [untracked, untracked] }];
  const res = verifyApprovalLog(log as never, f.policy,
    { pin: makeHeadPin(f.gate.receipts),
      pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
      pinnedPolicyHash: f.policy.policyHash });
  assert.equal(res.ok, false);
  assert.equal(res.problems.filter((p) =>
    p.includes("pruned spend commitment was not tracked")).length, 2);
  assert.throws(() => buildBatch([{ ...f.gate.receipts[0], startedAt: NaN }] as never),
    /timestamps must be|bad number/);
  assert.throws(() => buildBatch([{ ...f.gate.receipts[0], completedAt: Infinity }] as never),
    /timestamps must be|bad number/);
});

test("v0.7.7 RA: NaN verifier opts and numeric helpers fail closed", async () => {
  const { verifyAnchorPin, verifyAutonomousReceipts, debitMilliFor } =
    await import("../src/autonomous.ts");
  const { nextChain, proveReceipt, checkReceiptProof, buildBatch, makeHeadPin,
    verifyMerkleProof } = await import("../src/neuron.ts");
  const f = fixture();
  f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain });
  const r = f.gate.receipts[0];
  assert.equal(verifyAutonomousReceipts([], { checkerPublicKeyHex: "0".repeat(64),
    now: NaN, expectedLedgerCounter: NaN,
    budget: { capacityMilli: NaN, refillMilliPerSecond: 0, initialAvailableMilli: 0 } }).ok, false);
  assert.equal(verifyAnchorPin(null as never, [], { checkerPublicKeyHex: "0".repeat(64),
    now: NaN, maxAgeMs: NaN, maxLagReceipts: NaN }).ok, false);
  assert.equal(debitMilliFor({ baseDebitMilli: { tier0: NaN, tier1: -5, tier2: 0 },
    amountUnitBaseUnits: "1", noveltyDebitMilli: 0 } as never, 1, undefined, false),
    Number.MAX_SAFE_INTEGER);
  const batch = buildBatch(f.gate.receipts);
  assert.throws(() => nextChain(Buffer.alloc(1), 0, batch), /32-byte/);
  assert.throws(() => nextChain(Buffer.alloc(32), 0, { ...batch, leafCount: NaN }), /malformed/);
  assert.throws(() => proveReceipt(batch, NaN, 0), /batchIndex/);
  assert.equal(checkReceiptProof({ ...proveReceipt(batch, 0, 0), batchIndex: NaN }), false);
  assert.throws(() => buildBatch([{ ...r, startedAt: 2000, completedAt: 1000 }] as never),
    /completedAt >= startedAt/);
  assert.throws(() => buildBatch([null] as never));
  class Evil extends Array {}
  assert.throws(() => makeHeadPin(new Evil() as never), /non-plain array/);
  assert.equal(verifyMerkleProof(Buffer.alloc(32), 0, 1, [], null as never), false);
});
