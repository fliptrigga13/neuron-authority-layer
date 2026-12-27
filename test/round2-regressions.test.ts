import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import { ApprovalGate, signAdmin, type Proposal } from "../src/gate.ts";
import { compilePolicy, compilePolicyUpdate, diffPolicy, PolicyError, type PolicyDoc } from "../src/policy.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { makeBundle, verifyApprovalLog, verifyBundle } from "../src/verify.ts";
import { makeHeadPin } from "../src/neuron.ts";
import { createGateHandler } from "../src/plugin.ts";
import { FileAuthorityStore, InMemoryAuthorityStore } from "../src/store.ts";
import { hashJson } from "../src/canonical.ts";
import { signEvidence } from "../src/evidence.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

/* Regression tests for Round 1 verifier breaks B1-B18 + P0/P1 observes.
 * Builder-written from the verifier report; not the verifier's probes. */

function childChain(f: ReturnType<typeof fixture>) {
  const childDoc: CapabilityDoc = {
    v: 3, id: "cap-child", parentId: "cap1", policyHash: f.policy.policyHash,
    holder: f.subId, holderPublicKeyHex: f.sub.publicKeyHex,
    actions: ["pay_tool"], tools: ["paid_api"], effects: ["money"],
    maxAmount: "100000", recipients: ["PayeeA"], mints: ["Mint"],
    notBefore: NOW, expiresAt: NOW + 1800_000, tierCeiling: 1, delegationDepthRemaining: 1,
  };
  return { childDoc, chain: [...f.chain, mintCapability(f.agent, childDoc, { parent: f.capDoc, policy: f.policy })] };
}

test("B1/B2 presenter binding: truncation and bearer presentation refuse", () => {
  const f = fixture({}, { session: false });
  const { chain } = childChain(f);
  const pSub = f.pay("90000", { agentId: f.subId });
  assert.equal(f.gate.evaluate(pSub, { capabilityChain: chain, presenterProof: f.proofFor(pSub, f.sub, chain) }).verdict, "allow");
  const pTrunc = f.pay("400000", { agentId: f.subId });
  const r = f.gate.evaluate(pTrunc, { capabilityChain: f.chain, presenterProof: f.proofFor(pTrunc, f.sub, f.chain) });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "presenter_not_leaf_holder");
  const stranger = generateTestKey("TEST stranger");
  const pStranger = f.pay("400000", { agentId: hashJson("stranger") });
  assert.equal(f.gate.evaluate(pStranger, { capabilityChain: f.chain,
    presenterProof: f.proofFor(pStranger, stranger, f.chain) }).verdict, "refuse");
  const p2 = f.pay("400000");
  const r2 = f.gate.evaluate(p2, { capabilityChain: f.chain, presenterProof: f.proofFor(p2, stranger, f.chain) });
  assert.equal(r2.verdict, "refuse"); assert.equal(r2.reasonCode, "presenter_proof_refused");
  const p3 = f.pay("400000");
  assert.equal(f.gate.evaluate(p3, { capabilityChain: f.chain }).reasonCode, "presenter_proof_required");
});

test("B3/B12 bundle: self-certifying bundle and receipt tampering refuse", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const result = f.gate.evaluate(p, f.present(p, 2));
  assert.equal(result.verdict, "allow");
  const bundle = makeBundle({ signedPolicy: f.signedPolicy, evaluatedAt: EVAL, result, disclosePlaintext: true });
  assert.equal(verifyBundle(bundle, f.pins).ok, true);
  assert.equal(verifyBundle(bundle).ok, false);
  const atk = fixture();
  const ap = atk.pay("2000000");
  const atkBundle = makeBundle({ signedPolicy: atk.signedPolicy, evaluatedAt: EVAL, disclosePlaintext: true,
    result: atk.gate.evaluate(ap, atk.present(ap, 2)) });
  assert.equal(verifyBundle(atkBundle, f.pins).ok, false);
  assert.equal(verifyBundle({ ...bundle, trustedIssuers: [...f.trusted.entries()] } as never, f.pins).ok, false);
  // Hash-only receipt fields (plaintext recipient/amount/mint/nonce are
  // gone from receipts; their hashes are tamper-checked instead).
  for (const field of ["recipientHash","amountHash","agentId","callId","reason","capabilityHash",
    "modelOutputHash","tool","action","effect","mintHash","prevReceiptHash","approver","approvalNonceHash",
    "presentationHash","approvalRenderingHash","receiptMark",
    "startedAt","completedAt","verdict","tier","reasonCode","payloadHash","allowanceHash"] as const) {
    const tampered = { ...bundle, receipt: { ...bundle.receipt, [field]: field === "tier" ? 1 : "tampered" } };
    assert.equal(verifyBundle(tampered as never, f.pins).ok, false, `tamper ${field}`);
  }
});

test("B4 fabricated log refuses; signed log with pins verifies", () => {
  const f = fixture();
  f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain });
  const p = f.pay("2000000");
  f.gate.evaluate(p, f.present(p, 2));
  const pin = makeHeadPin(f.gate.receipts);
  const pins = { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex, pinnedPolicyHash: f.policy.policyHash };
  assert.equal(verifyApprovalLog(f.gate.receipts, f.policy, pins).ok, true);
  assert.equal(verifyApprovalLog(f.gate.receipts, f.policy).ok, false);
  const fake = f.gate.receipts.map((r) => ({ ...r, signatureHex: "0".repeat(128) }));
  assert.equal(verifyApprovalLog(fake, f.policy, { pin: makeHeadPin(fake as never),
    pinnedCheckerPublicKeyHex: f.checker.publicKeyHex }).ok, false);
  const atkChecker = generateTestKey("TEST attacker checker");
  assert.equal(verifyApprovalLog(f.gate.receipts, f.policy,
    { pin, pinnedCheckerPublicKeyHex: atkChecker.publicKeyHex }).ok, false);
  assert.equal(verifyApprovalLog([null, 42, "x"], f.policy, pins).ok, false);
  assert.equal(verifyApprovalLog(null, f.policy, pins).ok, false);
});

test("B5 registry effects: mislabelled money/irreversible cannot downgrade", () => {
  const base = fixture();
  const f = fixture({
    rules: [...base.doc.rules,
      { action: "mixed", effects: ["read", "money"], autoTierCeiling: 0,
        maxAmount: "5000000", askFirstAbove: "1000000", allowedRecipients: ["PayeeA", "BlockedPayee"],
        allowedMints: ["Mint"], periodLimit: "3000000", periodSeconds: 86400 }],
    toolRegistry: [...base.doc.toolRegistry,
      { tool: "mixed_tool", action: "mixed", effects: ["read", "money"],
        allowedArgs: ["amount", "recipient"], amountArg: "amount", recipientArg: "recipient" }],
  });
  const p: Proposal = { agentId: f.agentId, callId: "m1", tool: "mixed_tool", action: "mixed",
    effect: "read", args: { amount: "4000000", recipient: "BlockedPayee" },
    amount: "4000000", mint: "Mint", recipient: "BlockedPayee" };
  const r = f.gate.evaluate(p, { capabilityChain: f.chain });
  assert.notEqual(r.verdict, "allow"); assert.equal(r.reasonCode, "forbidden");
  const g = fixture();
  const send: Proposal = { agentId: g.agentId, callId: "s1", tool: "messenger", action: "send_message",
    effect: "external_send", args: { text: "final" }, recipient: "person-x" };
  const rs = g.gate.evaluate(send, { capabilityChain: g.chain, evidence: [g.memoryEvidence()] });
  assert.equal(rs.tier, 3); assert.equal(rs.verdict, "escalate");
  assert.equal(g.gate.evaluate(g.pay("100000", { tool: "shell" }), { capabilityChain: g.chain }).verdict, "halt_unknown");
  assert.equal(g.gate.evaluate(g.pay("100000", { args: { endpoint: "/x", realAmount: "9000000" } }),
    { capabilityChain: g.chain }).reasonCode, "unknown_arg");
  assert.equal(g.gate.evaluate(g.pay("100000", { args: { amount: "9000000" } }),
    { capabilityChain: g.chain }).reasonCode, "args_amount_mismatch");
});

test("B6 signed evidence: fabricated/name-only/stranger-signed refuse Tier 3", () => {
  const f = fixture();
  const p: Proposal = { agentId: f.agentId, callId: "t3", tool: "messenger", action: "send_message",
    effect: "irreversible_person", args: { text: "final" }, recipient: "person-x", irreversibleOnPerson: true };
  const fabricated = { kind: "memory", hash: hashJson("made-up"), source: "attacker",
    issuedAt: EVAL - 1000, expiresAt: EVAL + 600_000, approvedBy: "ApproverA",
    signer: "ApproverA", signerPublicKeyHex: f.approver.publicKeyHex, signatureHex: "0".repeat(128) };
  let r = f.gate.evaluate(p, f.present(p, 3, { evidence: [fabricated as never] }));
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "evidence_unsigned");
  const stranger = generateTestKey("TEST stranger");
  const strangerSigned = signEvidence(stranger, "ApproverA", { kind: "memory", hash: hashJson("x"),
    source: "attacker", issuedAt: EVAL - 1000, expiresAt: EVAL + 600_000, approvedBy: "ApproverA" });
  r = f.gate.evaluate(p, f.present(p, 3, { evidence: [strangerSigned] }));
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "evidence_unsigned");
  r = f.gate.evaluate(p, f.present(p, 3, { evidence: [f.memoryEvidence()] }));
  assert.equal(r.verdict, "allow", r.reason);
});

test("B7/B8 approval bound to agent+call; extra proposal fields halt", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const presented = f.present(p, 2);
  const otherCall = { ...p, callId: "other-call" };
  assert.equal(f.gate.evaluate(otherCall, { ...presented, presenterProof: f.proofFor(otherCall) }).verdict, "refuse");
  const otherAgent = { ...p, agentId: f.subId, callId: "other-agent" };
  assert.equal(f.gate.evaluate(otherAgent, { ...presented, presenterProof: f.proofFor(otherAgent, f.sub) }).verdict, "refuse");
  const extra = { ...f.pay("100000"), feeRecipient: "EvilPayee", destination2: "EvilPayee" } as never;
  const r = f.gate.evaluate(extra, { capabilityChain: f.chain });
  assert.equal(r.verdict, "halt_unknown"); assert.equal(r.reasonCode, "malformed_proposal");
  assert.equal(f.gate.evaluate(p, presented).verdict, "allow");
});

test("B9/B10 omission dodges: capability and forbid fail closed", () => {
  const f = fixture();
  const noMint = f.pay("100000"); delete (noMint as Record<string, unknown>).mint;
  assert.equal(f.gate.evaluate(noMint, { capabilityChain: f.chain }).verdict, "halt_unknown");
  const write: Proposal = { agentId: f.agentId, callId: "w1", tool: "writer", action: "write_doc",
    effect: "write_reversible", args: { amount: "50000" }, amount: "50000" };
  assert.notEqual(f.gate.evaluate(write, { capabilityChain: f.chain }).verdict, "allow");
  const g = fixture({ forbids: [{ id: "no-writes", action: "write_doc", minAmount: "0", reason: "all writes forbidden" }] });
  const write2: Proposal = { agentId: g.agentId, callId: "w2", tool: "writer", action: "write_doc",
    effect: "write_reversible", args: { to: "PayeeA" }, recipient: "PayeeA" };
  const r2 = g.gate.evaluate(write2, { capabilityChain: g.chain });
  assert.equal(r2.verdict, "refuse"); assert.equal(r2.reasonCode, "forbidden");
});

test("B11/B18 diff: globalPeriodSeconds and issuedAt widening caught", () => {
  const base = fixture({ globalPeriodLimit: "3000000", globalPeriodSeconds: 86400 });
  const next: PolicyDoc = { ...base.doc, version: 2, supersedesHash: base.policy.policyHash, globalPeriodSeconds: 1 };
  assert.ok(diffPolicy(base.doc, next).widening.some((w) => w.includes("globalPeriodSeconds")));
  assert.throws(() => compilePolicyUpdate(base.policy, signed(base.issuer, DOMAINS.policy, next), base.trusted), PolicyError);
  const backdated: PolicyDoc = { ...base.doc, version: 2, supersedesHash: base.policy.policyHash,
    issuedAt: NOW - 30 * 86_400_000 };
  assert.ok(diffPolicy(base.doc, backdated).widening.some((w) => w.includes("issuedAt")));
  assert.throws(() => compilePolicyUpdate(base.policy, signed(base.issuer, DOMAINS.policy, backdated), base.trusted), PolicyError);
  const noSup: PolicyDoc = { ...base.doc, version: 2 };
  assert.throws(() => compilePolicyUpdate(base.policy, signed(base.issuer, DOMAINS.policy, noSup), base.trusted), PolicyError);
});

test("B13/B14 no-throw atomicity: cert/modelReceipt malformed burns nothing", () => {
  const f = fixture();
  const p = f.pay("1500000");
  const presented = f.present(p, 2);
  const badCert = { ...presented.certificate, evil: 10n } as never;
  assert.equal(f.gate.evaluate(p, { ...presented, certificate: badCert }).verdict, "halt_unknown");
  assert.equal(f.gate.evaluate(p, presented).verdict, "allow");
  const g = fixture();
  const forgedModel = g.pay("100000", { modelReceipt: {
    v: 1, kind: "model", agentId: g.agentId, callId: "m1", startedAt: NOW, completedAt: NOW + 10,
    provider: "x", model: "y", requestHash: hashJson("r"), outputHash: "forged-not-a-hash" } as never });
  assert.equal(g.gate.evaluate(forgedModel, { capabilityChain: g.chain }).verdict, "halt_unknown");
  const bigintModel = g.pay("100000", { modelReceipt: {
    v: 1, kind: "model", agentId: g.agentId, callId: "m2", startedAt: NOW, completedAt: NOW + 10,
    provider: "x", model: "y", requestHash: hashJson("r"), outputHash: 10n } as never });
  assert.equal(g.gate.evaluate(bigintModel, { capabilityChain: g.chain }).verdict, "halt_unknown");
  assert.equal(g.gate.evaluate(g.pay("100000"), { capabilityChain: g.chain }).verdict, "allow");
});

test("B15/B16 getter TOCTOU halts; snapshot frozen; malformed never throws", () => {
  const f = fixture();
  let reads = 0;
  const evil: Record<string, unknown> = { ...f.pay("200000") };
  Object.defineProperty(evil, "amount", { enumerable: true, get: () => (++reads <= 3 ? "200000" : "4900000") });
  assert.equal(f.gate.evaluate(evil as never, { capabilityChain: f.chain }).verdict, "halt_unknown");
  const p = f.pay("200000");
  const ok = f.gate.evaluate(p, { capabilityChain: f.chain });
  assert.equal(ok.verdict, "allow");
  (p as Record<string, unknown>).amount = "4900000";
  assert.equal(ok.proposalSnapshot!.amount, "200000");
  assert.ok(Object.isFrozen(ok.proposalSnapshot));
  for (const badInput of [null, undefined, 42, "x", [], { agentId: 1 }])
    assert.equal(f.gate.evaluate(badInput as never, null as never).verdict, "halt_unknown");
  assert.equal(f.gate.evaluate(f.read(), { evidence: "nope" } as never).verdict, "halt_unknown");
  assert.equal(verifyBundle(null, f.pins).ok, false);
});

test("B17 plugin handler vetoes on callback throw", () => {
  const f = fixture();
  const handler = createGateHandler(f.gate, { agentIdHex: f.agentId, agentKey: f.agent,
    now: () => EVAL, capabilityChain: f.chain,
    certificateFor: () => { throw new Error("boom"); } });
  const decision = handler({ agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "px1", args: { amount: "200000", recipient: "PayeeA" } });
  assert.equal(decision.allow, false);
});

test("shared store: cross-instance replay, cap, pause, revocation hold (memory + file)", () => {
  const filePath = join(mkdtempSync(join(tmpdir(), "neuron-store-")), "state.json");
  for (const makeStores of [
    () => { const s = new InMemoryAuthorityStore({ sharedInstance: true }); return [s, s] as const; },
    () => [new FileAuthorityStore(filePath), new FileAuthorityStore(filePath)] as const,
  ]) {
    const [store1, store2] = makeStores();
    const f = fixture({}, { store: store1 });
    const gate2 = new ApprovalGate(f.policy, { now: () => EVAL, checkerKey: f.checker,
      store: store2, sessionAgentId: f.agentId, sessionKey: f.agent });
    const p = f.pay("1500000");
    const presented = f.present(p, 2);
    assert.equal(f.gate.evaluate(p, presented).verdict, "allow");
    const replay = gate2.evaluate(p, { ...presented,
      certificate: f.certificateFor(p, 2, { gateRef: gate2 }), presenterProof: f.proofFor(p) });
    assert.equal(replay.verdict, "refuse"); assert.equal(replay.reasonCode, "approval_replay");
    const p2 = f.pay("1500000");
    assert.equal(gate2.evaluate(p2, { ...f.present(p2, 2),
      certificate: f.certificateFor(p2, 2, { gateRef: gate2 }) }).verdict, "allow");
    assert.equal(gate2.evaluate(f.pay("100000"), { capabilityChain: f.chain }).reasonCode, "over_period_cap");
    assert.equal(f.gate.pause(f.admin("pause")).ok, true);
    assert.equal(gate2.evaluate(f.read(), { capabilityChain: f.chain }).reasonCode, "paused");
    assert.equal(f.gate.unpauseRuntime(f.admin("unpause")).ok, true);
    assert.equal(f.gate.revokeCapability("cap1", f.admin("revoke_capability", "cap1")).ok, true);
    assert.equal(gate2.evaluate(f.read(), { capabilityChain: f.chain }).reasonCode, "capability_refused");
  }
});

test("compiler guards: ask-first cap, Tier3 floor, key separation, read cap, freeze, no seedSpend", () => {
  const f = fixture();
  const noAggregate: PolicyDoc = { ...f.doc, rules: f.doc.rules.map((r) => {
    if (r.action !== "pay_tool") return r;
    const copy: Record<string, unknown> = { ...r };
    delete copy.periodLimit; delete copy.periodSeconds;
    return copy as never;
  }) };
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, noAggregate), f.trusted), PolicyError);
  const noTier3Ev: PolicyDoc = { ...f.doc, evidence: { ...f.doc.evidence, requiredTier3: [] } };
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, noTier3Ev), f.trusted), PolicyError);
  const issuerApprover: PolicyDoc = { ...f.doc, approvers: [{ name: "ApproverA", publicKeyHex: f.issuer.publicKeyHex }] };
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, issuerApprover), f.trusted), PolicyError);
  assert.throws(() => compilePolicy(signed(f.issuer, DOMAINS.policy, { ...f.doc, backdoor: true } as never), f.trusted), PolicyError);
  const r = f.gate.evaluate(f.read(), {});
  assert.notEqual(r.verdict, "allow"); assert.equal(r.tier, 2);
  assert.throws(() => { (f.policy.doc.forbids as unknown[]).push({ id: "x" }); });
  assert.throws(() => { (f.policy.rulesByAction as Map<string, unknown>).set("shell", {}); });
  assert.throws(() => { (f.policy.doc.rules[1].allowedRecipients as string[]).push("Evil"); });
  assert.equal((f.gate as unknown as Record<string, unknown>).seedSpend, undefined);
  const stranger = generateTestKey("TEST stranger");
  const badAdmin = signAdmin(stranger, { v: 1, action: "pause", target: null,
    policyHash: f.policy.policyHash, nonce: "x1", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.pause(badAdmin).ok, false);
  assert.equal(f.gate.paused, false);
  f.gate.evaluate(f.read(), { capabilityChain: f.chain });
  const copy = f.gate.receipts;
  assert.throws(() => { (copy as unknown[]).length = 0; });
  assert.ok(f.gate.receipts.length >= 1);
});

test("sliding window, call replay, certificate replay, unicode and unsafe args", () => {
  let now = EVAL;
  const base = fixture();
  const f = fixture({ rules: base.doc.rules.map((r) => r.action === "pay_tool"
    ? { ...r, periodLimit: "600000", periodSeconds: 60 } : r) }, { now: () => now });
  assert.equal(f.gate.evaluate(f.pay("300000"), { capabilityChain: f.chain }).verdict, "allow");
  now = EVAL + 30_000;
  assert.equal(f.gate.evaluate(f.pay("300000"), { capabilityChain: f.chain }).verdict, "allow");
  assert.equal(f.gate.evaluate(f.pay("1"), { capabilityChain: f.chain }).reasonCode, "over_period_cap");
  now = EVAL + 61_000;
  assert.equal(f.gate.evaluate(f.pay("300000"), { capabilityChain: f.chain }).verdict, "allow");
  assert.equal(f.gate.evaluate(f.pay("1"), { capabilityChain: f.chain }).reasonCode, "over_period_cap");

  const g = fixture();
  const p = g.pay("100000");
  assert.equal(g.gate.evaluate(p, { capabilityChain: g.chain }).verdict, "allow");
  const dup = g.gate.evaluate(p, { capabilityChain: g.chain });
  assert.equal(dup.verdict, "refuse");
  assert.ok(["call_replay", "presenter_proof_replay"].includes(dup.reasonCode));

  const d: Proposal = { agentId: g.agentId, callId: "d1", tool: "exporter", action: "export_data",
    effect: "data_release", args: { dataset: "x" }, recipient: "PayeeA" };
  const presented = g.present(d, 2);
  assert.equal(g.gate.evaluate(d, presented).verdict, "allow");
  const d2 = { ...d, callId: "d2" };
  const cert2 = { ...presented.certificate, callId: "d2",
    actionHash: g.certificateFor(d2, 2).actionHash,
    allowanceHash: g.gate.allowanceHashFor("export_data") };
  const replay = g.gate.evaluate(d2, { capabilityChain: g.chain, certificate: cert2,
    approvalToken: g.tokenFor(d2, 2), presenterProof: g.proofFor(d2) });
  assert.equal(replay.verdict, "refuse"); assert.equal(replay.reasonCode, "certificate_replay");

  assert.equal(g.gate.evaluate(g.pay("100000", { recipient: "Payee\u200bA" }),
    { capabilityChain: g.chain }).verdict, "halt_unknown");
  assert.equal(g.gate.evaluate(g.pay("100000", { args: { endpoint: 9007199254740993 } }),
    { capabilityChain: g.chain }).verdict, "halt_unknown");
});
