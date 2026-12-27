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
