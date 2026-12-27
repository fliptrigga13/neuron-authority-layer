import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixture, NOW, EVAL } from "./fixture.ts";
import { DOMAINS, generateTestKey, signDoc, signed } from "../src/keys.ts";
import { compilePolicy, compilePolicyUpdate, diffPolicy, PolicyError,
  type PolicyDoc } from "../src/policy.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { ApprovalGate, approvalTokenFor, buildCertificate, presenterProofFor,
  signAdmin, signSuccessorReset, type Proposal } from "../src/gate.ts";
import { makeHeadPin, type ApprovalReceipt } from "../src/neuron.ts";
import { verifyApprovalLog, verifyBundle } from "../src/verify.ts";
import { createGateHandler } from "../src/plugin.ts";
import { FileAuthorityStore, InMemoryAuthorityStore } from "../src/store.ts";
import { hashJson } from "../src/canonical.ts";

/* Round 3 builder regressions, written from the Round 2 verifier report's
 * K1-K9 break descriptions + priority observes. Verifier probes not copied. */

function successor(f: ReturnType<typeof fixture>, overrides: Partial<PolicyDoc> = {}) {
  const doc: PolicyDoc = { ...f.doc, version: 2, supersedesHash: f.policy.policyHash, ...overrides };
  const signedNext = signed(f.issuer, DOMAINS.policy, doc);
  const { policy, diff } = compilePolicyUpdate(f.policy, signedNext, f.trusted);
  return { doc, signedNext, policy, diff };
}
function wideningAck(f: ReturnType<typeof fixture>, nextDoc: PolicyDoc, nextHash: string) {
  const diff = diffPolicy(f.doc, nextDoc);
  return signed(f.issuer, DOMAINS.wideningAck, {
    v: 1 as const, issuer: f.issuer.name, oldPolicyHash: f.policy.policyHash,
    newPolicyHash: nextHash, wideningHash: hashJson([...diff.widening].sort()),
    issuedAt: NOW + 500,
  });
}
function successorChain(f: ReturnType<typeof fixture>, policyHash: string,
  extra: Partial<CapabilityDoc> = {}) {
  const cap: CapabilityDoc = { ...f.capDoc, id: "cap-succ", policyHash, ...extra };
  return { cap, chain: [mintCapability(f.issuer, cap, { policy: undefined })] };
}
function logOk(f: ReturnType<typeof fixture>, gate: ApprovalGate,
  policy = f.policy, initialState?: Parameters<typeof verifyApprovalLog>[2] extends never ? never : object) {
  const receipts = gate.receipts;
  const check = verifyApprovalLog(receipts, policy, {
    pin: makeHeadPin(receipts), pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
    pinnedPolicyHash: policy.policyHash, ...(initialState ? { initialState } : {}),
  } as never);
  assert.equal(check.ok, true, check.problems.join("; "));
  return check;
}

test("K1 effect removal is widening: tool, rule, money, external; ack compiles", () => {
  const f = fixture();
  const downgrade: PolicyDoc = { ...f.doc, version: 2, supersedesHash: f.policy.policyHash,
    rules: f.doc.rules.map((r) => r.action === "send_message"
      ? { ...r, effects: ["external_send" as const] } : r),
    toolRegistry: f.doc.toolRegistry.map((t) => t.tool === "messenger"
      ? { ...t, effects: ["external_send" as const] } : t) };
  const diff = diffPolicy(f.doc, downgrade);
  assert.ok(diff.widening.some((w) => w.includes("messenger") && w.includes("effect set changed")), diff.widening.join(";"));
  assert.ok(diff.widening.some((w) => w.includes("send_message") && w.includes("effect set changed")));
  assert.throws(() => compilePolicyUpdate(f.policy, signed(f.issuer, DOMAINS.policy, downgrade), f.trusted), PolicyError);
  // With the exact signed ack it compiles (governance, not silent).
  const nextPolicy = compilePolicy(signed(f.issuer, DOMAINS.policy, downgrade), f.trusted);
  const ack = wideningAck(f, downgrade, nextPolicy.policyHash);
  assert.equal(compilePolicyUpdate(f.policy, signed(f.issuer, DOMAINS.policy, downgrade), f.trusted, ack)
    .policy.policyHash, nextPolicy.policyHash);
  // Removing money / external_send / clearing to read are all widening in diff.
  for (const [label, mutate] of [
    ["money removed", (d: PolicyDoc) => { d.rules = d.rules.map((r) => r.action === "pay_tool" ? { ...r, effects: ["write_reversible" as const] } : r); }],
    ["external removed", (d: PolicyDoc) => { d.toolRegistry = d.toolRegistry.map((t) => t.tool === "messenger" ? { ...t, effects: ["irreversible_person" as const] } : t); }],
    ["effect added", (d: PolicyDoc) => { d.toolRegistry = d.toolRegistry.map((t) => t.tool === "search" ? { ...t, effects: ["read" as const, "data_release" as const] } : t); }],
  ] as const) {
    const d: PolicyDoc = structuredClone(f.doc); mutate(d);
    assert.ok(diffPolicy(f.doc, d).widening.some((w) => w.includes("effect set changed")), label);
  }
});

test("K1 diff audit: mutate every governance field both ways", () => {
  const f = fixture({ globalPeriodLimit: "3000000", globalPeriodSeconds: 86400 });
  const wideningCases: Array<[string, (d: PolicyDoc) => void]> = [
    ["maxAmount up", (d) => { d.rules[1].maxAmount = "9000000"; }],
    ["maxAmount dropped", (d) => { delete d.rules[1].maxAmount; }],
    ["askFirst up", (d) => { d.rules[1].askFirstAbove = "2000000"; }],
    ["periodLimit up", (d) => { d.rules[1].periodLimit = "9000000"; }],
    ["periodSeconds down", (d) => { d.rules[1].periodSeconds = 60; }],
    ["recipients widened", (d) => { d.rules[1].allowedRecipients = ["PayeeA", "Evil"]; }],
    ["recipients dropped", (d) => { delete d.rules[1].allowedRecipients; }],
    ["mints widened", (d) => { d.rules[1].allowedMints = ["Mint", "EvilMint"]; }],
    ["allowedArgs added", (d) => { d.toolRegistry[1].allowedArgs = [...d.toolRegistry[1].allowedArgs, "fee"]; }],
    ["allowedArgs removed", (d) => { d.toolRegistry[1].allowedArgs = ["amount", "recipient"]; }],
    ["amountArg rebound", (d) => { d.toolRegistry[1].amountArg = "endpoint"; }],
    ["amountArg dropped", (d) => { delete d.toolRegistry[1].amountArg; }],
    ["tool removed", (d) => { d.toolRegistry = d.toolRegistry.filter((t) => t.tool !== "exporter"); }],
    ["rule removed", (d) => { d.rules = d.rules.filter((r) => r.action !== "export_data"); }],
    ["approver added", (d) => { d.approvers = [...d.approvers, { name: "Evil", publicKeyHex: "a".repeat(64) }]; }],
    ["approver removed", (d) => { d.approvers = []; }],
    ["approver revoked in doc", (d) => { d.approvers = [{ ...d.approvers[0], revoked: true }]; }],
    ["agent added", (d) => { d.agents = [...d.agents, { agentId: "evil", publicKeyHex: "b".repeat(64) }]; }],
    ["evidence issuer removed", (d) => { d.evidenceIssuers = []; }],
    ["evidence kinds changed", (d) => { d.evidenceIssuers = [{ ...d.evidenceIssuers[0], kinds: ["model"] }]; }],
    ["forbid removed", (d) => { d.forbids = d.forbids.slice(1); }],
    ["forbid changed", (d) => { d.forbids = [{ ...d.forbids[0], recipient: "SomeoneElse" }, d.forbids[1]]; }],
    ["global limit up", (d) => { d.globalPeriodLimit = "9000000"; }],
    ["global seconds down", (d) => { d.globalPeriodSeconds = 60; }],
    ["checker changed", (d) => { d.checkerPublicKeyHex = "c".repeat(64); }],
    ["read exception on", (d) => { d.allowReadWithoutCapability = true; }],
    ["requiredTier3 dropped", (d) => { d.evidence = { ...d.evidence, requiredTier3: [] }; }],
    ["evidence age up", (d) => { d.evidence = { ...d.evidence, tier3MaxAgeMs: 999_999 }; }],
    ["delegation depth up", (d) => { d.maxDelegationDepth = 9; }],
    ["approval age up", (d) => { d.approvalMaxAgeMs = 999_999; }],
    ["expiry extended", (d) => { d.expiresAt = d.expiresAt + 1000; }],
    ["revoked cap un-revoked", (d) => { d.revokedCapabilityIds = []; }],
  ];
  const withRevoked: PolicyDoc = { ...structuredClone(f.doc), revokedCapabilityIds: ["cap-x"] };
  for (const [label, mutate] of wideningCases) {
    const base = label.includes("un-revoked") ? withRevoked : f.doc;
    const d: PolicyDoc = structuredClone(base); mutate(d);
    assert.ok(diffPolicy(base, d).widening.length > 0, `${label} must be widening`);
  }
  const narrowingCases: Array<[string, (d: PolicyDoc) => void]> = [
    ["maxAmount down", (d) => { d.rules[1].maxAmount = "1000000"; }],
    ["recipients narrowed", (d) => { d.rules[1].allowedRecipients = ["PayeeA"]; d.rules[1].allowedRecipients = []; }],
    ["forbid added", (d) => { d.forbids = [...d.forbids, { id: "x", action: "read", reason: "no" }]; }],
    ["agent removed", (d) => { d.agents = d.agents.slice(0, 1); }],
    ["requiredTier2 added", (d) => { d.evidence = { ...d.evidence, requiredTier2: ["tool"] }; }],
  ];
  for (const [label, mutate] of narrowingCases) {
    const d: PolicyDoc = structuredClone(f.doc); d.version = 2; mutate(d);
    assert.equal(diffPolicy(f.doc, d).widening.length, 0, `${label} must not be widening: ${diffPolicy(f.doc, d).widening.join(";")}`);
  }
});

test("K2 certificate at Tier 1 burns; token at Tier 1 does not; genuine log verifies", () => {
  const f = fixture();
  const p = f.pay("100000");
  const cert = f.certificateFor(p, 2);
  const presented = { capabilityChain: f.chain, certificate: cert, presenterProof: f.proofFor(p) };
  assert.equal(f.gate.evaluate(p, presented).verdict, "allow");
  // Fresh proposal + fresh cert carrying the same nonce: burn at Tier 1 refuses.
  const p1b = f.pay("100000");
  const certSameNonce = buildCertificate({ proposal: p1b, policy: f.policy,
    capabilityChain: f.chain, evidence: [], allowanceHash: f.gate.allowanceHashFor(p1b.action),
    tier: 2, nonce: cert.nonce, expiresAt: EVAL + 300_000 });
  const replay = f.gate.evaluate(p1b, { capabilityChain: f.chain,
    certificate: certSameNonce, presenterProof: f.proofFor(p1b) });
  assert.equal(replay.verdict, "refuse"); assert.equal(replay.reasonCode, "certificate_replay");
  // Token presented at Tier 1: validated, not burned.
  const p2 = f.pay("100000");
  const token = f.tokenFor(p2, 2, { nonce: "tier1-token" });
  assert.equal(f.gate.evaluate(p2, { capabilityChain: f.chain, approvalToken: token,
    presenterProof: f.proofFor(p2) }).verdict, "allow");
  const big = f.pay("2000000");
  const bigPresented = f.present(big, 2, { nonce: "tier1-token" });
  assert.equal(f.gate.evaluate(big, bigPresented).verdict, "allow",
    "approval nonce presented at Tier 1 must still be spendable at Tier 2");
  logOk(f, f.gate);
});

test("K3 tierCeiling 0, read exception, autoTierCeiling 0: genuine logs verify", () => {
  const f = fixture();
  const cap0: CapabilityDoc = { ...f.capDoc, id: "cap0", tierCeiling: 0 };
  const chain0 = [mintCapability(f.issuer, cap0, { policy: f.policy })];
  const p = f.pay("400000");
  const presented = {
    capabilityChain: chain0, evidence: [],
    certificate: buildCertificate({ proposal: p, policy: f.policy, capabilityChain: chain0,
      evidence: [], allowanceHash: f.gate.allowanceHashFor(p.action), tier: 2,
      nonce: "cert-ceiling0", expiresAt: EVAL + 300_000 }),
    approvalToken: approvalTokenFor(f.approver, { approver: "ApproverA", proposal: p, policy: f.policy,
      capabilityChain: chain0, evidence: [], tier: 2, nonce: "n-ceiling0",
      issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 }),
    presenterProof: f.proofFor(p, f.agent, chain0),
  };
  const r = f.gate.evaluate(p, presented);
  assert.equal(r.verdict, "allow"); assert.equal(r.tier, 2);
  const readP = f.read();
  assert.equal(f.gate.evaluate(readP, { capabilityChain: chain0,
    presenterProof: f.proofFor(readP, f.agent, chain0) }).tier, 0);
  logOk(f, f.gate);

  const g = fixture({ allowReadWithoutCapability: true });
  const rp = g.read();
  const rr = g.gate.evaluate(rp, { presenterProof: g.proofFor(rp, g.agent, null) });
  assert.equal(rr.verdict, "allow"); assert.equal(rr.tier, 0);
  logOk(g, g.gate);

  const h = fixture({ rules: fixture().doc.rules.map((r) => r.action === "pay_tool"
    ? { ...r, autoTierCeiling: 0 as const } : r) });
  const hp = h.pay("100000");
  const hr = h.gate.evaluate(hp, h.present(hp, 2));
  assert.equal(hr.verdict, "allow"); assert.equal(hr.tier, 2);
  logOk(h, h.gate);
});

test("K4 FrozenLookup: prototype injection cannot inject an approver; gate fields private", () => {
  const f = fixture();
  const evil = generateTestKey("TEST evil");
  assert.throws(() => Map.prototype.set.call(f.policy.approversByName, "Evil",
    { name: "Evil", publicKeyHex: evil.publicKeyHex }));
  assert.throws(() => (f.policy.approversByName as never as Map<string, unknown>).set("Evil", {}));
  assert.throws(() => (f.policy.toolsByName as never as Map<string, unknown>).delete("paid_api"));
  assert.throws(() => (f.policy.rulesByAction as never as Map<string, unknown>).clear());
  assert.equal(f.policy.approversByName.has("Evil"), false);
  const copy = [...f.policy.approversByName.values()];
  copy.push({ name: "Evil", publicKeyHex: evil.publicKeyHex });
  assert.equal(f.policy.approversByName.has("Evil"), false);
  // Evil-signed Tier 3 still refuses.
  const p: Proposal = { agentId: f.agentId, callId: "evil-1", tool: "messenger",
    action: "send_message", effect: "irreversible_person",
    args: { to: "person-x", text: "hi" }, recipient: "person-x", irreversibleOnPerson: true };
  const ev = [f.memoryEvidence()];
  const presented = { capabilityChain: f.chain, evidence: ev,
    certificate: f.certificateFor(p, 3, { evidence: ev }),
    approvalToken: approvalTokenFor(evil, { approver: "Evil", proposal: p, policy: f.policy,
      capabilityChain: f.chain, evidence: ev, tier: 3, nonce: "evil-n",
      issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 }),
    presenterProof: f.proofFor(p) };
  assert.equal(f.gate.evaluate(p, presented).verdict, "refuse");
  // Replacing public-looking fields cannot swap the private store/policy.
  assert.deepEqual(Object.keys(f.gate).filter((k) => ["policy", "store", "opts"].includes(k)), []);
  (f.gate as unknown as Record<string, unknown>).store = new InMemoryAuthorityStore();
  (f.gate as unknown as Record<string, unknown>).policy = null;
  assert.equal(f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
});

test("K5 plugin config cannot override registry economics", () => {
  const f = fixture();
  for (const tools of [
    { paid_api: { action: "pay_tool", effect: "money" as const, amountArg: "endpoint" } },
    { paid_api: { action: "pay_tool", effect: "money" as const, recipientArg: "endpoint" } },
    { paid_api: { action: "read", effect: "money" as const } },
    { paid_api: { action: "pay_tool", effect: "read" as const } },
    { messenger: { action: "send_message", effect: "external_send" as const, irreversibleOnPerson: false } },
    { shell: { action: "exec", effect: "write_reversible" as const } },
  ]) {
    assert.throws(() => createGateHandler(f.gate, { agentIdHex: f.agentId, tools }), /regist/);
  }
  // Decoy endpoint amount with no registry amount arg present: veto, not allow.
  const handler = createGateHandler(f.gate, { agentIdHex: f.agentId, agentKey: f.agent,
    capabilityChain: f.chain, now: () => EVAL,
    tools: { paid_api: { action: "pay_tool", effect: "money", amountArg: "amount",
      recipientArg: "recipient", mint: "Mint" } } });
  const decoy = handler({ agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "decoy-1", args: { endpoint: "400000", recipient: "PayeeA" } });
  assert.equal(decoy.allow, false);
  const good = handler({ agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "good-1", args: { endpoint: "/x", amount: "100000", recipient: "PayeeA" } });
  assert.equal(good.allow, true);
  // Null args and session mismatch veto.
  assert.equal(handler({ agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "null-args", args: null as never }).allow, false);
  const bound = createGateHandler(f.gate, { agentIdHex: f.agentId, agentKey: f.agent,
    capabilityChain: f.chain, now: () => EVAL, expectedSessionId: "session-1" });
  assert.equal(bound({ agentId: f.agentId, sessionId: "other", toolName: "search",
    toolCallId: "sess-1", args: { q: "x" } }).allow, false);
});

test("K6 callback throws after commit cannot veto; exactly-once receipt/snapshot", () => {
  const f = fixture();
  let receipts = 0; let snapshots = 0;
  const handler = createGateHandler(f.gate, { agentIdHex: f.agentId, agentKey: f.agent,
    capabilityChain: f.chain, now: () => EVAL,
    tools: { paid_api: { action: "pay_tool", effect: "money", mint: "Mint" } },
    onReceipt: () => { receipts++; throw new Error("receipt sink down"); },
    onAllowSnapshot: () => { snapshots++; throw new Error("snapshot sink down"); } });
  const payload = { agentId: f.agentId, sessionId: "s", toolName: "paid_api",
    toolCallId: "cb-1", args: { endpoint: "/x", amount: "100000", recipient: "PayeeA" } };
  const first = handler(payload);
  assert.equal(first.allow, true, "committed allow stands despite callback throws");
  if (first.allow) {
    assert.equal(first.callbackErrors.length, 2);
    assert.equal(first.proposalSnapshot.amount, "100000");
  }
  assert.equal(receipts, 1); assert.equal(snapshots, 1);
  assert.equal(f.gate.receipts.filter((r) => r.verdict === "allow").length, 1);
  const retry = handler(payload);
  assert.equal(retry.allow, false, "retry is replay of the committed allow, not a fresh allow");
  assert.equal(receipts, 2, "exactly one receipt delivery per invocation");
  logOk(f, f.gate);
});

test("K7 malformed/wrong checker key halts, burns nothing, never throws", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  for (const badKey of [
    { ...f.checker, privateKeyHex: "zz" },
    { ...f.checker, privateKeyHex: generateTestKey("TEST wrong").privateKeyHex },
    { ...f.checker, publicKeyHex: generateTestKey("TEST wrong2").publicKeyHex },
  ]) {
    const gate = new ApprovalGate(f.policy, { checkerKey: badKey, store,
      now: () => EVAL, sessionAgentId: f.agentId, sessionKey: f.agent });
    assert.ok(gate.keyProblem);
    const r = gate.evaluate(f.pay("100000"), { capabilityChain: f.chain });
    assert.equal(r.verdict, "halt_unknown"); assert.equal(r.tier, 4);
    assert.equal(r.reasonCode, "checker_key_invalid");
    assert.equal(r.receipt.signatureHex, "");
  }
  assert.equal(store.snapshot(f.policy.policyHash).receipts.length, 0);
  const good = new ApprovalGate(f.policy, { checkerKey: f.checker, store,
    now: () => EVAL, sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(good.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
  // Malformed session key: no proof minted, refuse, no throw.
  const badSession = new ApprovalGate(f.policy, { checkerKey: f.checker, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: { ...f.agent, privateKeyHex: "zz" } });
  assert.ok(badSession.keyProblem);
  const sr = badSession.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(sr.verdict, "refuse"); assert.equal(sr.reasonCode, "presenter_proof_required");
});

test("K8 null pins / malformed inputs return not-ok, never throw", () => {
  const f = fixture();
  assert.equal(verifyApprovalLog([], f.policy, null).ok, false);
  assert.equal(verifyApprovalLog([], f.policy, undefined).ok, false);
  assert.equal(verifyApprovalLog(null, null as never, null).ok, false);
  assert.equal(verifyBundle({}, null).ok, false);
  assert.equal(verifyBundle(null, null).ok, false);
  assert.equal(verifyBundle({}, { trustedIssuers: null as never }).ok, false);
  assert.throws(() => compilePolicy(f.signedPolicy, null as never), PolicyError);
  for (const field of ["capabilityChain", "approvalToken", "evidence", "certificate", "presenterProof"]) {
    const r = f.gate.evaluate(f.pay("100000"), { [field]: null } as never);
    assert.equal(r.verdict, "halt_unknown", field);
  }
  assert.equal(f.gate.evaluate(null, null).verdict, "halt_unknown");
});

test("K9 store rollback is deep (nested mutation rolls back)", () => {
  const store = new InMemoryAuthorityStore();
  store.transact("h", (s) => { s.spendEvents.push({ action: "pay_tool", amount: "100", at: 1, callKey: "a:1" }); });
  assert.throws(() => store.transact("h", (s) => {
    s.spendEvents[0].amount = "999999"; s.nonces.push("n1"); s.paused = true;
    throw new Error("boom");
  }));
  const snap = store.snapshot("h");
  assert.equal(snap.spendEvents[0].amount, "100");
  assert.deepEqual(snap.nonces, []); assert.equal(snap.paused, false);
  snap.spendEvents[0].amount = "555";
  assert.equal(store.snapshot("h").spendEvents[0].amount, "100", "snapshot is a copy");
});

test("presenter proof bound to policy hash (cross-policy refused, incl. read exception)", () => {
  const f = fixture({ allowReadWithoutCapability: true });
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL });
  const { policy: succ } = successor(f);
  const p = f.read();
  const oldProof = f.proofFor(p, f.agent, null);
  // Predecessor must commit real state (signed genesis) before a
  // successor can inherit it (M2); mere construction proves nothing.
  assert.equal(gate1.evaluate(p, { presenterProof: oldProof }).verdict, "allow");
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL,
    predecessorPolicyHash: f.policy.policyHash });
  // Predecessor is sealed on inheritance: concurrent decisions halt.
  const pSealed = f.read();
  assert.equal(gate1.evaluate(pSealed,
    { presenterProof: f.proofFor(pSealed, f.agent, null) }).reasonCode, "policy_superseded");
  const p2 = { ...p, callId: "cross-policy" };
  const cross = presenterProofFor(f.agent, { proposal: p2, capabilityChain: null, policy: f.policy,
    nonce: "cross-1", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  const r = gate2.evaluate(p2, { presenterProof: cross });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "presenter_proof_refused");
  const bound = presenterProofFor(f.agent, { proposal: p2, capabilityChain: null, policy: succ,
    nonce: "cross-2", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(gate2.evaluate(p2, { presenterProof: bound }).verdict, "allow");
});

test("successor inherits pause/revocation/spend; signed reset ack resets; log needs initial pin", () => {
  const f = fixture();
  const store = new InMemoryAuthorityStore({ sharedInstance: true });
  const gate1 = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate1.evaluate(f.pay("500000"), { capabilityChain: f.chain }).verdict, "allow");
  assert.equal(gate1.pause(f.admin("pause")).ok, true);
  const { policy: succ } = successor(f);
  const { chain: succChain } = successorChain(f, succ.policyHash);
  // successorChain minted without policy check; re-mint properly:
  const succCap: CapabilityDoc = { ...f.capDoc, id: "cap-succ", policyHash: succ.policyHash };
  const chain2 = [mintCapability(f.issuer, succCap, { policy: succ })];
  void succChain;
  const gate2 = new ApprovalGate(succ, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent, predecessorPolicyHash: f.policy.policyHash });
  const initial = gate2.exportState();
  const initialState = { nonces: initial.priorState.spentNonces, certNonces: initial.priorState.spentCertNonces,
    calls: initial.priorState.spentCalls, presenterNonces: initial.priorState.spentPresenterNonces,
    spendEvents: initial.priorSpendEvents, highWaterMs: initial.priorState.highWaterMs,
    commitmentSalt: initial.commitmentSalt };
  assert.equal(gate2.paused, true, "runtime pause carries to successor");
  assert.equal(gate2.evaluate(f.pay("100000"), { capabilityChain: chain2 }).reasonCode, "paused");
  const unpause = signAdmin(f.issuer, { v: 1, action: "unpause", target: null,
    policyHash: succ.policyHash, nonce: "unpause-succ", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(gate2.unpauseRuntime(unpause).ok, true);
  // Inherited spend 500000 counts toward the 3000000 period cap.
  for (let i = 0; i < 5; i++)
    assert.equal(gate2.evaluate(f.pay("500000"), { capabilityChain: chain2 }).verdict, "allow");
  assert.equal(gate2.evaluate(f.pay("500000"), { capabilityChain: chain2 }).reasonCode, "over_period_cap");
  logOk(f, gate2, succ, initialState);
  const noPin = verifyApprovalLog(gate2.receipts, succ, {
    pin: makeHeadPin(gate2.receipts), pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
    pinnedPolicyHash: succ.policyHash });
  assert.equal(noPin.ok, false, "successor log without initial-state pin must not verify");

  // Signed reset ack: fresh state, no inheritance.
  const g = fixture();
  const store2 = new InMemoryAuthorityStore({ sharedInstance: true });
  const gg1 = new ApprovalGate(g.policy, { checkerKey: g.checker, store: store2, now: () => EVAL,
    sessionAgentId: g.agentId, sessionKey: g.agent });
  assert.equal(gg1.pause(g.admin("pause")).ok, true);
  const { policy: succ2 } = successor(g);
  const resetAck = signSuccessorReset(g.issuer, { v: 1, issuer: g.issuer.name,
    predecessorPolicyHash: g.policy.policyHash, successorPolicyHash: succ2.policyHash,
    issuedAt: NOW + 500 });
  const gg2 = new ApprovalGate(succ2, { checkerKey: g.checker, store: store2, now: () => EVAL,
    sessionAgentId: g.agentId, sessionKey: g.agent,
    predecessorPolicyHash: g.policy.policyHash, successorResetAck: resetAck });
  assert.equal(gg2.paused, false, "signed reset ack clears inherited pause");
  const badAck = signSuccessorReset(g.approver, { v: 1, issuer: g.issuer.name,
    predecessorPolicyHash: g.policy.policyHash, successorPolicyHash: succ2.policyHash,
    issuedAt: NOW + 500 });
  const store3 = new InMemoryAuthorityStore({ sharedInstance: true });
  assert.throws(() => new ApprovalGate(succ2, { checkerKey: g.checker, store: store3,
    predecessorPolicyHash: g.policy.policyHash, successorResetAck: badAck }), /reset ack refused/);
});

test("revoked approver evidence invalid; evidence issuer separation enforced", () => {
  const f = fixture();
  assert.equal(f.gate.revokeApprover("ApproverA", f.admin("revoke_approver", "ApproverA")).ok, true);
  const p: Proposal = { agentId: f.agentId, callId: "rev-ev", tool: "messenger",
    action: "send_message", effect: "irreversible_person",
    args: { to: "person-x", text: "hi" }, recipient: "person-x", irreversibleOnPerson: true };
  const r = f.gate.evaluate(p, { capabilityChain: f.chain, evidence: [f.memoryEvidence()],
    presenterProof: f.proofFor(p) });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "evidence_unsigned");

  const base = fixture();
  for (const issuers of [
    [{ name: "bad", publicKeyHex: base.approver.publicKeyHex, kinds: ["tool" as const] }],
    [{ name: "bad", publicKeyHex: base.evidenceIssuer.publicKeyHex, kinds: ["memory" as const] }],
    [{ name: "a", publicKeyHex: base.evidenceIssuer.publicKeyHex, kinds: ["tool" as const] },
     { name: "b", publicKeyHex: base.evidenceIssuer.publicKeyHex, kinds: ["data" as const] }],
    [{ name: "bad", publicKeyHex: base.agent.publicKeyHex, kinds: ["tool" as const] }],
    [{ name: "bad", publicKeyHex: base.checker.publicKeyHex, kinds: ["tool" as const] }],
  ]) {
    const doc = { ...base.doc, evidenceIssuers: issuers };
    assert.throws(() => compilePolicy(signed(base.issuer, DOMAINS.policy, doc), base.trusted),
      PolicyError, JSON.stringify(issuers.map((i) => i.name)));
  }
});

test("log verifier second line (disclosed payloads): re-signed expired cert/proof, dup presenter, token swap, args decoy", () => {
  // Hash-only receipts carry no plaintext presentation; the semantic
  // second line runs on explicitly disclosed audit payloads, hash-checked
  // against the receipt commitments.
  const f = fixture();
  const p = f.pay("2000000");
  const result = f.gate.evaluate(p, f.present(p, 2));
  assert.equal(result.verdict, "allow");
  const genuine = structuredClone(f.gate.receipts) as ApprovalReceipt[];
  const genuinePayload = structuredClone(result.auditPayload)!;
  const resign = (receipts: ApprovalReceipt[]): ApprovalReceipt[] => {
    let prev = "0".repeat(64);
    return receipts.map((r) => {
      const { signatureHex, ...unsigned } = { ...r, prevReceiptHash: prev };
      const signedR = { ...unsigned, signatureHex: signDoc(f.checker, DOMAINS.receipt, unsigned) };
      prev = makeHeadPin([signedR as ApprovalReceipt]).headHash;
      return signedR as ApprovalReceipt;
    });
  };
  const check = (receipts: ApprovalReceipt[], payloads: unknown[]) => verifyApprovalLog(receipts, f.policy, {
    pin: makeHeadPin(receipts), pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
    pinnedPolicyHash: f.policy.policyHash, disclosedPayloads: payloads as never });
  assert.equal(check(resign(structuredClone(genuine)), [structuredClone(genuinePayload)]).ok, true,
    "re-signed genuine disclosed still verifies");
  // Hash-only genuine also verifies (commitments/chain/signatures).
  assert.equal(verifyApprovalLog(genuine, f.policy, { pin: makeHeadPin(genuine),
    pinnedCheckerPublicKeyHex: f.checker.publicKeyHex,
    pinnedPolicyHash: f.policy.policyHash }).ok, true, "hash-only genuine verifies");

  const expiredCertPayload = structuredClone(genuinePayload);
  expiredCertPayload.certificate!.expiresAt = EVAL - 1;
  const expiredCert = structuredClone(genuine);
  expiredCert[0].certificateHash = hashJson(expiredCertPayload.certificate);
  assert.equal(check(resign(expiredCert), [expiredCertPayload]).ok, false, "expired certificate");

  const expiredProofPayload = structuredClone(genuinePayload);
  expiredProofPayload.presenterProof = presenterProofFor(f.agent, { proposal: p,
    capabilityChain: f.chain, policy: f.policy, nonce: "expired-proof",
    issuedAt: EVAL - 500_000, expiresAt: EVAL - 1 });
  assert.equal(check(resign(structuredClone(genuine)), [expiredProofPayload]).ok, false, "expired presenter proof");

  const tokenSwapPayload = structuredClone(genuinePayload);
  tokenSwapPayload.approvalToken = approvalTokenFor(f.approver, { approver: "ApproverA", proposal: p,
    policy: f.policy, capabilityChain: f.chain, evidence: [], tier: 2,
    nonce: genuinePayload.approvalToken!.doc.nonce, issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000,
    extra: { effectiveEffects: ["read"] } });
  assert.equal(check(resign(structuredClone(genuine)), [tokenSwapPayload]).ok, false, "token effectiveEffects swap");

  const decoyPayload = structuredClone(genuinePayload);
  (decoyPayload.proposal.args as Record<string, unknown>).amount = "1";
  assert.equal(check(resign(structuredClone(genuine)), [decoyPayload]).ok, false, "args amount decoy");

  // Duplicate presenter nonce across two genuine allows, disclosed.
  const g = fixture();
  const a = g.pay("100000"); const b = g.pay("100000");
  const proofA = presenterProofFor(g.agent, { proposal: a, capabilityChain: g.chain,
    policy: g.policy, nonce: "dup-proof", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  const ra = g.gate.evaluate(a, { capabilityChain: g.chain, presenterProof: proofA });
  assert.equal(ra.verdict, "allow");
  const receipts = structuredClone(g.gate.receipts) as ApprovalReceipt[];
  const second = structuredClone(receipts[0]);
  second.callId = b.callId;
  const dupPayloadB = structuredClone(ra.auditPayload)!;
  dupPayloadB.proposal = b;
  dupPayloadB.presenterProof = presenterProofFor(g.agent, { proposal: b, capabilityChain: g.chain,
    policy: g.policy, nonce: "dup-proof", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  const dupLog = resign([...receipts, second]);
  const dupCheck = verifyApprovalLog(dupLog, g.policy, {
    pin: makeHeadPin(dupLog), pinnedCheckerPublicKeyHex: g.checker.publicKeyHex,
    pinnedPolicyHash: g.policy.policyHash,
    disclosedPayloads: [structuredClone(ra.auditPayload), dupPayloadB] as never });
  assert.equal(dupCheck.ok, false, "duplicate presenter nonce / fabricated second allow");
  assert.ok(dupCheck.problems.some((x) => x.includes("presenter")), dupCheck.problems.join(";"));
});

test("clock rollback cannot refill caps (monotonic high-water)", () => {
  let now = NOW + 1800_000;
  const f = fixture({}, { now: () => now });
  for (let i = 0; i < 6; i++)
    assert.equal(f.gate.evaluate(f.pay("500000"), { capabilityChain: f.chain }).verdict, "allow");
  now = NOW + 60_000; // rollback ~29 minutes
  const r = f.gate.evaluate(f.pay("500000"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "over_period_cap");
  assert.equal(r.receipt.completedAt, NOW + 1800_000, "decision time is monotonic");
  logOk(f, f.gate);
});

test("zero-amount default call-rate cap", () => {
  const f = fixture();
  for (let i = 0; i < 100; i++)
    assert.equal(f.gate.evaluate(f.pay("0"), { capabilityChain: f.chain }).verdict, "allow", `call ${i}`);
  const r = f.gate.evaluate(f.pay("0"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "over_call_cap");
  logOk(f, f.gate);
});

test("file store: signed state tamper refused, stale lock recovered, lock loss aborts", () => {
  const dir = mkdtempSync(join(tmpdir(), "neuron-r3-"));
  const path = join(dir, "state.json");
  const stateKey = generateTestKey("TEST store state");
  const f = fixture();
  const store = new FileAuthorityStore(path, { stateKey });
  const gate = new ApprovalGate(f.policy, { checkerKey: f.checker, store, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
  // Tamper: clear single-use state inside the envelope.
  const env = JSON.parse(readFileSync(path, "utf8"));
  for (const s of Object.values(env.states) as Array<Record<string, unknown>>) {
    s.calls = []; s.presenterNonces = []; s.spendEvents = []; s.receipts = [];
  }
  writeFileSync(path, JSON.stringify(env));
  // Opening proof cannot be proven on tampered signed state:
  // construction itself fails closed (never a silent fresh gate).
  assert.throws(() => new ApprovalGate(f.policy, { checkerKey: f.checker,
    store: new FileAuthorityStore(path, { stateKey }), now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent }), /signature does not verify/);

  // Stale lock recovery is bounded.
  const path2 = join(dir, "state2.json");
  const store2 = new FileAuthorityStore(path2, { stateKey, staleLockMs: 1000, lockTimeoutMs: 5000 });
  writeFileSync(`${path2}.lock`, "dead:token");
  const old = new Date(Date.now() - 60_000);
  utimesSync(`${path2}.lock`, old, old);
  const t0 = Date.now();
  store2.transact("h", (s) => { s.paused = true; });
  assert.ok(Date.now() - t0 < 4000, "stale lock recovered in bounded time");
  assert.equal(store2.snapshot("h").paused, true);
  // Lock deleted mid-transaction: commit aborts, nothing overwritten.
  assert.throws(() => store2.transact("h", (s) => {
    s.paused = false; unlinkSync(`${path2}.lock`);
  }), /lock lost/);
  assert.equal(store2.snapshot("h").paused, true);
  // Unsigned legacy state refused when a key is configured.
  const path3 = join(dir, "state3.json");
  writeFileSync(path3, JSON.stringify({ h: { paused: false } }));
  assert.throws(() => new FileAuthorityStore(path3, { stateKey }).snapshot("h"), /unsigned/);
});

test("property: random genuine sequences verify; random mutations never allow", () => {
  // Seeded LCG: deterministic across runs.
  const rng = (seed: number) => () => {
    seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648;
  };
  for (const seed of [7, 42, 1234]) {
    const f = fixture();
    const rand = rng(seed);
    let allows = 0;
    for (let i = 0; i < 60; i++) {
      const pick = rand();
      let r;
      if (pick < 0.3) {
        const p = f.read(); r = f.gate.evaluate(p, { capabilityChain: f.chain, presenterProof: f.proofFor(p) });
      } else if (pick < 0.55) {
        const p = f.pay("10000"); r = f.gate.evaluate(p, { capabilityChain: f.chain, presenterProof: f.proofFor(p) });
      } else if (pick < 0.7) {
        const p: Proposal = { agentId: f.agentId, callId: `w-${seed}-${i}`, tool: "writer",
          action: "write_doc", effect: "write_reversible",
          args: { to: "PayeeA", amount: "10000", text: "x" }, amount: "10000", recipient: "PayeeA" };
        r = f.gate.evaluate(p, { capabilityChain: f.chain, presenterProof: f.proofFor(p) });
      } else if (pick < 0.85) {
        const p: Proposal = { agentId: f.agentId, callId: `e-${seed}-${i}`, tool: "exporter",
          action: "export_data", effect: "data_release", args: { dataset: "d" }, recipient: "PayeeA" };
        r = f.gate.evaluate(p, f.present(p, 2));
      } else {
        const p: Proposal = { agentId: f.agentId, callId: `s-${seed}-${i}`, tool: "messenger",
          action: "send_message", effect: "irreversible_person",
          args: { to: "person-x", text: "hi" }, recipient: "person-x", irreversibleOnPerson: true };
        r = f.gate.evaluate(p, f.present(p, 3, { evidence: [f.memoryEvidence()] }));
      }
      if (r.verdict === "allow") allows++;
      else assert.fail(`genuine action ${i} seed ${seed} refused: ${r.reasonCode} ${r.reason}`);
    }
    assert.equal(allows, 60);
    logOk(f, f.gate);
  }
  // Mutations of a genuine Tier 2 presentation never allow.
  const f = fixture();
  const rand = rng(99);
  const mutations: Array<(p: Proposal, presented: ReturnType<typeof f.present>) => [Proposal, unknown]> = [
    (p, pr) => [{ ...p, amount: "2000001" }, pr],
    (p, pr) => [{ ...p, recipient: "EvilPayee" }, pr],
    (p, pr) => [{ ...p, callId: `${p.callId}-x` }, pr],
    (p, pr) => [{ ...p, agentId: f.subId }, pr],
    (p, pr) => [{ ...p, args: { endpoint: "/evil" } }, pr],
    (p, pr) => [p, { ...pr, evidence: [f.memoryEvidence()] }],
    (p, pr) => [p, { ...pr, certificate: { ...pr.certificate, nonce: "other-cert" }, approvalToken: f.tokenFor(p, 2, { extra: { amount: "1" } }) }],
    (p, pr) => [p, { ...pr, presenterProof: presenterProofFor(f.agent, { proposal: p,
      capabilityChain: f.chain, nonce: "unbound", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 }) }],
  ];
  for (let i = 0; i < 80; i++) {
    const p = f.pay("2000000");
    const presented = f.present(p, 2);
    const [mp, mpr] = mutations[Math.floor(rand() * mutations.length)](p, presented);
    const r = f.gate.evaluate(mp, mpr);
    assert.notEqual(r.verdict, "allow", `mutation ${i} allowed`);
  }
});

test("session exclusivity, admin governance, model receipt freshness", () => {
  const f = fixture();
  const exclusive = new ApprovalGate(f.policy, { checkerKey: f.checker, now: () => EVAL,
    sessionAgentId: f.agentId, sessionKey: f.agent, sessionExclusive: true });
  const subP = f.pay("100000", { agentId: f.subId });
  const r = exclusive.evaluate(subP, { capabilityChain: f.chain, presenterProof: f.proofFor(subP, f.sub) });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "session_agent_mismatch");
  assert.equal(exclusive.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");
  // Approver may pause, may not revoke another approver; issuer may.
  const approverPause = signAdmin(f.approver, { v: 1, action: "pause", target: null,
    policyHash: f.policy.policyHash, nonce: "ap-pause", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.pause(approverPause).ok, true);
  const approverRevoke = signAdmin(f.approver, { v: 1, action: "revoke_approver", target: "ApproverA",
    policyHash: f.policy.policyHash, nonce: "ap-revoke", issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });
  assert.equal(f.gate.revokeApprover("ApproverA", approverRevoke).ok, false);
  // Stale model receipt halts.
  const g = fixture();
  const stale = g.pay("100000", { modelReceipt: {
    v: 1, kind: "model", agentId: g.agentId, callId: "m-stale",
    startedAt: NOW - 900_000, completedAt: NOW - 900_000,
    provider: "x", model: "y", requestHash: hashJson("r"), outputHash: hashJson("o") } });
  const sr = g.gate.evaluate(stale, { capabilityChain: g.chain });
  assert.equal(sr.verdict, "halt_unknown"); assert.equal(sr.reasonCode, "malformed_model_receipt");
});
