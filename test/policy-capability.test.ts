import { test } from "node:test";
import assert from "node:assert/strict";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import {
  compilePolicy, compilePolicyUpdate, diffPolicy, PolicyError, type PolicyDoc,
} from "../src/policy.ts";
import {
  CapabilityError, isNarrowing, mintCapability, verifyCapabilityChain, type CapabilityDoc,
} from "../src/capability.ts";
import { hashJson } from "../src/canonical.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

test("compile rejects auto-allow above Tier 1 (Article Zero not configurable)", () => {
  const f = fixture();
  for (const ceiling of [2, 3, 4]) {
    const bad: PolicyDoc = {
      ...f.doc,
      rules: [{ action: "pay_tool", effects: ["money"], autoTierCeiling: ceiling as never }],
    };
    assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, bad), f.trusted), PolicyError);
  }
});

test("compile rejects forged policy, untrusted issuer, tampered doc, wrong domain", () => {
  const f = fixture();
  const stranger = generateTestKey("TEST stranger");
  assert.throws(() => compilePolicy(signed(stranger, DOMAINS.policy, f.doc), f.trusted), PolicyError);
  const tampered = signed(f.issuer, DOMAINS.policy, f.doc);
  tampered.doc = { ...f.doc, rules: [{ action: "pay_tool", effects: ["money"], autoTierCeiling: 1, maxAmount: "999999999" }] };
  assert.throws(() => compilePolicy(tampered, f.trusted), PolicyError);
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.approval, f.doc), f.trusted), PolicyError);
  assert.throws(
    () => compilePolicy(signed(f.issuer, DOMAINS.policy, f.doc), new Map([["other", f.issuer.publicKeyHex]])),
    PolicyError
  );
});

test("compile rejects duplicate approver names/keys, no approver, bad evidence policy", () => {
  const f = fixture();
  const dup: PolicyDoc = { ...f.doc, approvers: [f.doc.approvers[0], f.doc.approvers[0]] };
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, dup), f.trusted), PolicyError);
  const none: PolicyDoc = { ...f.doc, approvers: [] };
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, none), f.trusted), PolicyError);
  const badEv: PolicyDoc = {
    ...f.doc,
    evidence: { tier2MaxAgeMs: 1000, tier3MaxAgeMs: 2000, requiredTier2: [], requiredTier3: [] },
  };
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, badEv), f.trusted), PolicyError);
});

test("delegation narrowing: valid child verifies, every widening dimension refused at mint and runtime", () => {
  const f = fixture();
  const childBase: CapabilityDoc = {
    v: 3, id: "cap2", parentId: "cap1", policyHash: f.policy.policyHash,
    holder: f.subId, holderPublicKeyHex: f.sub.publicKeyHex,
    actions: ["pay_tool"], tools: ["paid_api"], effects: ["money"],
    maxAmount: "250000", recipients: ["PayeeA"], mints: ["Mint"],
    notBefore: NOW, expiresAt: NOW + 1800_000, tierCeiling: 1,
    delegationDepthRemaining: 1,
  };
  const child = mintCapability(f.agent, childBase, { parent: f.capDoc, policy: f.policy });
  const ok = verifyCapabilityChain([...f.chain, child], f.policy, EVAL);
  assert.equal(ok.ok, true);

  const widenings: Array<[string, Partial<CapabilityDoc>]> = [
    ["actions", { actions: ["read", "pay_tool", "shell"] }],
    ["tools dropped", { tools: undefined }],
    ["tools widened", { tools: ["paid_api", "shell"] }],
    ["effects widened", { effects: ["money", "unknown"] as never }],
    ["maxAmount", { maxAmount: "900000" }],
    ["recipients dropped", { recipients: undefined }],
    ["recipients widened", { recipients: ["PayeeA", "PayeeB"] }],
    ["mints widened", { mints: ["Mint", "Other"] }],
    ["expiry", { expiresAt: NOW + 7200_000 }],
    ["notBefore earlier", { notBefore: NOW - 1000 }],
    ["tier ceiling", { tierCeiling: 2 }],
    ["depth not consumed", { delegationDepthRemaining: 2 }],
    ["policy hash", { policyHash: hashJson("other") }],
  ];
  for (const [label, patch] of widenings) {
    const doc: Record<string, unknown> = { ...childBase, ...patch };
    for (const k of Object.keys(doc)) if (doc[k] === undefined) delete doc[k];
    assert.notEqual(isNarrowing(f.capDoc, doc as never), null, `isNarrowing: ${label}`);
    assert.throws(
      () => mintCapability(f.agent, doc as never, { parent: f.capDoc, policy: f.policy }),
      CapabilityError, `mint: ${label}`
    );
    // runtime: even if a buggy/forged minter signs it, the checker refuses
    const forged = signed(f.agent, DOMAINS.capability, doc as never);
    const checked = verifyCapabilityChain([...f.chain, forged], f.policy, EVAL);
    assert.equal(checked.ok, false, `runtime: ${label}`);
  }
});

test("capability chain: expired, not-yet-valid, wrong signer, depth exceeded, tier3 ceiling refused", () => {
  const f = fixture();
  const expired: CapabilityDoc = { ...f.capDoc, id: "capX", expiresAt: NOW + 500 };
  const checked = verifyCapabilityChain(
    [signed(f.issuer, DOMAINS.capability, expired)], f.policy, EVAL
  );
  assert.equal(checked.ok, false); assert.match(checked.reason!, /expired/);

  const stranger = generateTestKey("TEST stranger");
  const wrongSigner = verifyCapabilityChain(
    [signed(stranger, DOMAINS.capability, f.capDoc)], f.policy, EVAL
  );
  assert.equal(wrongSigner.ok, false);

  const deep: CapabilityDoc = { ...f.capDoc, id: "capD", delegationDepthRemaining: 99 };
  assert.equal(
    verifyCapabilityChain([signed(f.issuer, DOMAINS.capability, deep)], f.policy, EVAL).ok, false
  );
  assert.throws(() => mintCapability(f.issuer, deep, { policy: f.policy }), CapabilityError);

  const tier3: CapabilityDoc = { ...f.capDoc, id: "capT", tierCeiling: 3 as never };
  assert.equal(
    verifyCapabilityChain([signed(f.issuer, DOMAINS.capability, tier3)], f.policy, EVAL).ok, false
  );
});

test("deterministic mutation sweep: random child mutations never verify if widened", () => {
  const f = fixture();
  let seed = 42;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  let widenedChecked = 0;
  for (let i = 0; i < 200; i++) {
    const doc: CapabilityDoc = {
      v: 3, id: `cap-m${i}`, parentId: "cap1", policyHash: f.policy.policyHash,
      holder: f.subId, holderPublicKeyHex: f.sub.publicKeyHex,
      actions: rnd() < 0.5 ? ["pay_tool"] : ["pay_tool", "export_data"],
      tools: ["paid_api"], effects: ["money"],
      maxAmount: String(Math.floor(rnd() * 1_000_000)),
      recipients: ["PayeeA"], mints: ["Mint"],
      notBefore: NOW, expiresAt: NOW + Math.floor(rnd() * 7200_000) + 1,
      tierCeiling: rnd() < 0.5 ? 1 : 2,
      delegationDepthRemaining: 1,
    };
    const widening = isNarrowing(f.capDoc, doc);
    const checked = verifyCapabilityChain(
      [...f.chain, signed(f.agent, DOMAINS.capability, doc)], f.policy, EVAL
    );
    if (widening) {
      widenedChecked++;
      assert.equal(checked.ok, false, `mutation ${i} widened (${widening}) but verified`);
    }
  }
  assert.ok(widenedChecked > 50, `sweep exercised ${widenedChecked} widened mutations`);
});

test("policy diff: narrowing update compiles without ack", () => {
  const f = fixture();
  const next: PolicyDoc = {
    ...f.doc, version: 2, supersedesHash: f.policy.policyHash,
    rules: f.doc.rules.map((r) =>
      r.action === "pay_tool" ? { ...r, maxAmount: "2000000", askFirstAbove: "500000" } : r
    ),
    forbids: [...f.doc.forbids, { id: "no-export", action: "export_data", reason: "exports off" }],
  };
  const { diff } = compilePolicyUpdate(f.policy, signed(f.issuer, DOMAINS.policy, next), f.trusted);
  assert.deepEqual(diff.widening, []);
  assert.ok(diff.narrowing.length > 0);
});

test("policy update cannot silently widen: each widening dimension needs exact signed ack", () => {
  const f = fixture();
  const widenings: Array<[string, Partial<PolicyDoc>]> = [
    ["cap raised", { rules: f.doc.rules.map((r) => r.action === "pay_tool" ? { ...r, maxAmount: "9000000" } : r) }],
    ["ask-first raised", { rules: f.doc.rules.map((r) => r.action === "pay_tool" ? { ...r, askFirstAbove: "2000000" } : r) }],
    ["recipients widened", { rules: f.doc.rules.map((r) => r.action === "pay_tool" ? { ...r, allowedRecipients: ["PayeeA", "PayeeB"] } : r) }],
    ["forbid removed", { forbids: [] }],
    ["approver added", { approvers: [...f.doc.approvers, { name: "Second", publicKeyHex: generateTestKey("TEST second").publicKeyHex }] }],
    ["expiry extended", { expiresAt: NOW + 2 * 86_400_000 }],
    ["delegation depth raised", { maxDelegationDepth: 5 }],
    ["evidence age raised", { evidence: { ...f.doc.evidence, tier3MaxAgeMs: 300_000 } }],
    ["required evidence dropped", { evidence: { ...f.doc.evidence, requiredTier3: ["model"] } }],
    ["rule added", { rules: [...f.doc.rules, { action: "shell", effects: ["write_reversible"], autoTierCeiling: 0 }],
      toolRegistry: [...f.doc.toolRegistry, { tool: "shell_tool", action: "shell", effects: ["write_reversible"], allowedArgs: [] }] }],
    ["approval window raised", { approvalMaxAgeMs: 900_000 }],
  ];
  for (const [label, patch] of widenings) {
    const next: PolicyDoc = { ...f.doc, version: 2, supersedesHash: f.policy.policyHash, ...patch };
    const signedNext = signed(f.issuer, DOMAINS.policy, next);
    assert.throws(
      () => compilePolicyUpdate(f.policy, signedNext, f.trusted),
      PolicyError, `silent widening must refuse: ${label}`
    );
    // with exact ack it compiles, and the widening is named
    const nextCompiled = compilePolicy(signedNext, f.trusted);
    const diff = diffPolicy(f.doc, next);
    assert.ok(diff.widening.length > 0, label);
    const ack = signed(f.issuer, DOMAINS.wideningAck, {
      v: 1 as const, issuer: f.doc.issuer,
      oldPolicyHash: f.policy.policyHash, newPolicyHash: nextCompiled.policyHash,
      wideningHash: hashJson([...diff.widening].sort()), issuedAt: EVAL,
    });
    const { policy } = compilePolicyUpdate(f.policy, signedNext, f.trusted, ack);
    assert.equal(policy.policyHash, nextCompiled.policyHash);
    // ack naming a different widening list refuses
    const badAck = signed(f.issuer, DOMAINS.wideningAck, { ...ack.doc, wideningHash: hashJson(["nothing"]) });
    assert.throws(() => compilePolicyUpdate(f.policy, signedNext, f.trusted, badAck), PolicyError);
  }
});
