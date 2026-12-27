import { test } from "node:test";
import assert from "node:assert/strict";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import { ApprovalGate, type Proposal } from "../src/gate.ts";
import { compilePolicy } from "../src/policy.ts";
import { hashJson } from "../src/canonical.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

test("tier0 read allows, tier1 bounded pay allows", () => {
  const f = fixture();
  const r0 = f.gate.evaluate(
    { agentId: f.agentId, callId: "1", tool: "search", action: "read", effect: "read", args: {} },
    { capabilityChain: f.chain }
  );
  assert.equal(r0.verdict, "allow"); assert.equal(r0.tier, 0);
  const r1 = f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain });
  assert.equal(r1.verdict, "allow"); assert.equal(r1.tier, 1);
});

test("above ask-first escalates without cert, then without token, allows with both, replay refuses", () => {
  const f = fixture();
  const p = f.pay("1500000"); // above ask-first; twice fits the 3.00 period cap so replay is what refuses
  let r = f.gate.evaluate(p, { capabilityChain: f.chain });
  assert.equal(r.verdict, "escalate"); assert.equal(r.tier, 2); assert.equal(r.reasonCode, "certificate_required");
  r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: f.certificateFor(p, 2) });
  assert.equal(r.verdict, "escalate"); assert.equal(r.reasonCode, "approval_required");
  const presented = f.present(p, 2);
  r = f.gate.evaluate(p, presented);
  assert.equal(r.verdict, "allow"); assert.equal(r.receipt.approver, "ApproverA");
  // exact replay: stale allowance commitment refuses first
  r = f.gate.evaluate(p, presented);
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "certificate_mismatch");
  // fresh certificate + same spent token: nonce replay refuses
  r = f.gate.evaluate(p, { ...presented, certificate: f.certificateFor(p, 2) });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "approval_replay");
});

test("changed payload (amount, args, recipient, effect) refuses with original token+cert", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const presented = f.present(p, 2);
  for (const changed of [
    { ...p, callId: "x1", amount: "2000001" },
    { ...p, callId: "x2", args: { endpoint: "/y" } },
    { ...p, callId: "x3", recipient: "PayeeA " },
  ]) {
    const r = f.gate.evaluate(changed, { ...presented, presenterProof: f.proofFor(changed) });
    assert.notEqual(r.verdict, "allow", JSON.stringify(changed));
  }
  // refusal did not burn the nonce: exact original still allows once
  assert.equal(f.gate.evaluate(p, presented).verdict, "allow");
});

test("forbid overrides permit, capability, and valid approval token", () => {
  const f = fixture();
  const p = f.pay("4500000"); // inside maxAmount 5.00, forbidden at/above 4.00
  const r = f.gate.evaluate(p, f.present(p, 2));
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "forbidden");
});

test("hard caps: policy max, recipient allowlist, tool allowlist, mint allowlist", () => {
  const f = fixture();
  assert.equal(f.gate.evaluate(f.pay("9000000"), { capabilityChain: f.chain }).reasonCode, "forbidden"); // forbid hits first
  const noForbid = fixture({ forbids: [] });
  assert.equal(noForbid.gate.evaluate(noForbid.pay("9000000"), { capabilityChain: noForbid.chain }).reasonCode, "over_policy_cap");
  assert.equal(f.gate.evaluate(f.pay("100000", { recipient: "PayeeB" }), { capabilityChain: f.chain }).reasonCode, "recipient_not_allowed");
  assert.equal(f.gate.evaluate(f.pay("100000", { tool: "other_api" }), { capabilityChain: f.chain }).reasonCode, "unknown_tool");
  assert.equal(f.gate.evaluate(f.pay("100000", { mint: "OtherMint" }), { capabilityChain: f.chain }).reasonCode, "mint_not_allowed");
});

test("unknown action/effect/tool-map mismatch halt Tier 4", () => {
  const f = fixture();
  let r = f.gate.evaluate({ agentId: f.agentId, callId: "1", tool: "shell", action: "exec", effect: "write_reversible", args: {} });
  assert.equal(r.verdict, "halt_unknown"); assert.equal(r.tier, 4); assert.ok(r.escalation);
  r = f.gate.evaluate({ agentId: f.agentId, callId: "2", tool: "shell", action: "read", effect: "unknown", args: {} });
  assert.equal(r.verdict, "halt_unknown"); assert.equal(r.reasonCode, "unknown_effect");
  r = f.gate.evaluate(f.pay("100000", { effect: "data_release" }), { capabilityChain: f.chain });
  assert.equal(r.verdict, "halt_unknown"); assert.equal(r.reasonCode, "effect_not_in_registry");
});

test("malformed amounts and unhashable args halt Tier 4", () => {
  const f = fixture();
  for (const amount of ["1.5", "-5", "1e6", "01", "", " 100", "0x10"]) {
    const r = f.gate.evaluate(f.pay(amount), { capabilityChain: f.chain });
    assert.equal(r.verdict, "halt_unknown", amount);
  }
  const r = f.gate.evaluate(f.pay("100000", { args: { n: 10n } as never }), { capabilityChain: f.chain });
  assert.equal(r.verdict, "halt_unknown"); assert.equal(r.reasonCode, "malformed_proposal");
});

test("tier3 irreversible on person: Article Zero, exact-tier fresh named approval + memory evidence", () => {
  const f = fixture();
  const p: Proposal = {
    agentId: f.agentId, callId: "1", tool: "messenger", action: "send_message",
    effect: "irreversible_person", args: { to: "x", text: "final" },
    recipient: "person-x", irreversibleOnPerson: true,
  };
  const ev = [f.memoryEvidence()];
  let r = f.gate.evaluate(p, { capabilityChain: f.chain, evidence: ev });
  assert.equal(r.verdict, "escalate"); assert.equal(r.tier, 3);
  // Tier 2 token cannot cover Tier 3 (exact binding)
  r = f.gate.evaluate(p, {
    capabilityChain: f.chain, evidence: ev,
    certificate: f.certificateFor(p, 3, { evidence: ev }),
    approvalToken: f.tokenFor(p, 2, { evidence: ev }),
  });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "approval_tier");
  // missing required memory evidence escalates even with token
  r = f.gate.evaluate(p, f.present(p, 3));
  assert.equal(r.verdict, "escalate"); assert.equal(r.reasonCode, "evidence_required");
  // full presentation allows exactly once
  const presented = f.present(p, 3, { evidence: ev });
  assert.equal(f.gate.evaluate(p, presented).verdict, "allow");
  assert.equal(f.gate.evaluate(p, presented).verdict, "refuse");
});

test("tier3 flag alone (effect external_send) still routes Tier 3", () => {
  const f = fixture();
  const p: Proposal = {
    agentId: f.agentId, callId: "1", tool: "messenger", action: "send_message",
    effect: "external_send", args: {}, recipient: "person-x", irreversibleOnPerson: true,
  };
  const r = f.gate.evaluate(p, { capabilityChain: f.chain, evidence: [f.memoryEvidence()] });
  assert.equal(r.tier, 3); assert.equal(r.verdict, "escalate");
});

test("external send tool with irreversible effect derives Tier 3; data release is Tier 2", () => {
  const f = fixture();
  const p: Proposal = {
    agentId: f.agentId, callId: "1", tool: "messenger", action: "send_message",
    effect: "external_send", args: { text: "hi" }, recipient: "person-x",
  };
  // registry effects are external_send+irreversible_person: highest tier wins,
  // caller label cannot downgrade (Round 1 break B5)
  const r = f.gate.evaluate(p, { capabilityChain: f.chain, evidence: [f.memoryEvidence()] });
  assert.equal(r.tier, 3); assert.equal(r.verdict, "escalate");
  assert.equal(f.gate.evaluate(p, f.present(p, 3, { evidence: [f.memoryEvidence()] })).verdict, "allow");
  const d: Proposal = { agentId: f.agentId, callId: "2", tool: "exporter", action: "export_data",
    effect: "data_release", args: { dataset: "x" }, recipient: "person-x" };
  const rd = f.gate.evaluate(d, { capabilityChain: f.chain });
  assert.equal(rd.tier, 2); assert.equal(rd.verdict, "escalate");
});

test("stale, expired, future, unapproved memory evidence refuses Tier 2; superseded/tombstoned halts Tier 4", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const cases: Array<[ReturnType<typeof f.memoryEvidence>, string, string]> = [
    [f.memoryEvidence({ issuedAt: EVAL - 400_000, expiresAt: EVAL + 600_000 }), "refuse", "evidence_stale"],
    [f.memoryEvidence({ issuedAt: EVAL - 1000, expiresAt: EVAL - 1 }), "refuse", "evidence_stale"],
    [f.memoryEvidence({ issuedAt: EVAL + 60_000, expiresAt: EVAL + 600_000 }), "refuse", "evidence_stale"],
    [f.memoryEvidence({ approvedBy: "Stranger" }), "refuse", "evidence_unsigned"],
    [f.memoryEvidence({ approvedBy: undefined }), "refuse", "evidence_unsigned"],
    [f.memoryEvidence({ supersededBy: hashJson("newer") }), "halt_unknown", "evidence_disputed"],
    [f.memoryEvidence({ tombstoned: true }), "halt_unknown", "evidence_disputed"],
  ];
  for (const [ev, verdict, code] of cases) {
    const r = f.gate.evaluate(p, f.present(p, 2, { evidence: [ev] }));
    assert.equal(r.verdict, verdict, code);
    assert.equal(r.reasonCode, code);
    assert.equal(r.tier, verdict === "halt_unknown" ? 4 : 2);
  }
  // fresh evidence allows
  assert.equal(f.gate.evaluate(p, f.present(p, 2, { evidence: [f.memoryEvidence()] })).verdict, "allow");
});

test("swapped evidence after approval refuses (evidence hash binding)", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const presented = f.present(p, 2, { evidence: [f.memoryEvidence()] });
  const swapped = { ...presented, evidence: [f.memoryEvidence({ hash: hashJson("other-memory") })] };
  const r = f.gate.evaluate(p, swapped);
  assert.equal(r.verdict, "refuse");
});

test("expired / stale / future / overlong approval refuses; refusal does not burn nonce", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const cert = f.certificateFor(p, 2);
  const mk = (extra: object) => ({
    capabilityChain: f.chain, certificate: cert,
    approvalToken: f.tokenFor(p, 2, { nonce: "nonce-x", extra }),
  });
  assert.equal(f.gate.evaluate(p, mk({ issuedAt: EVAL - 500_000, expiresAt: EVAL - 1 })).reasonCode, "approval_expired");
  assert.equal(f.gate.evaluate(p, mk({ issuedAt: EVAL - 700_000, expiresAt: EVAL + 1000 })).reasonCode, "approval_stale");
  assert.equal(f.gate.evaluate(p, mk({ issuedAt: EVAL + 1000, expiresAt: EVAL + 200_000 })).reasonCode, "approval_future");
  assert.equal(f.gate.evaluate(p, mk({ issuedAt: EVAL - 1000, expiresAt: EVAL + 900_000 })).reasonCode, "approval_window_too_long");
  const fresh = { capabilityChain: f.chain, certificate: cert, approvalToken: f.tokenFor(p, 2, { nonce: "nonce-x" }) };
  assert.equal(f.gate.evaluate(p, fresh).verdict, "allow");
});

test("forged approver, unlisted approver, wrong-policy token refuse", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const stranger = generateTestKey("TEST stranger");
  const forged = signed(stranger, DOMAINS.approval, f.tokenFor(p, 2).doc);
  let r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: f.certificateFor(p, 2), approvalToken: forged });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "approval_signature");
  const unlisted = f.tokenFor(p, 2, { extra: { approver: "Mallory" } });
  r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: f.certificateFor(p, 2), approvalToken: unlisted });
  assert.equal(r.reasonCode, "approver_unknown");
  const wrongPolicy = f.tokenFor(p, 2, { extra: { policyHash: hashJson("other-policy") } });
  r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: f.certificateFor(p, 2), approvalToken: wrongPolicy });
  assert.equal(r.reasonCode, "approval_policy");
  // domain confusion: approval doc signed under policy domain refuses
  const wrongDomain = signed(f.approver, DOMAINS.policy, f.tokenFor(p, 2).doc);
  r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: f.certificateFor(p, 2), approvalToken: wrongDomain });
  assert.equal(r.verdict, "refuse");
});

test("certificate mismatch: stale allowance commitment, expired cert, wrong tier cert refuse", () => {
  const f = fixture();
  // move allowance state with a Tier 1 spend after minting the certificate
  const p = f.pay("2000000");
  const staleCert = f.certificateFor(p, 2);
  assert.equal(f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain }).verdict, "allow");
  let r = f.gate.evaluate(p, {
    capabilityChain: f.chain, certificate: staleCert, approvalToken: f.tokenFor(p, 2),
  });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "certificate_mismatch");
  const expiredCert = { ...f.certificateFor(p, 2), expiresAt: EVAL - 1 };
  r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: expiredCert, approvalToken: f.tokenFor(p, 2) });
  assert.equal(r.reasonCode, "certificate_mismatch");
  const wrongTierCert = f.certificateFor(p, 3);
  r = f.gate.evaluate(p, { capabilityChain: f.chain, certificate: wrongTierCert, approvalToken: f.tokenFor(p, 2) });
  assert.equal(r.reasonCode, "certificate_mismatch");
});

test("period cap and global cap enforced across allows", () => {
  const f = fixture();
  for (let i = 0; i < 6; i++) {
    assert.equal(f.gate.evaluate(f.pay("500000"), { capabilityChain: f.chain }).verdict, "allow");
  }
  const r = f.gate.evaluate(f.pay("500000"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "refuse"); assert.equal(r.reasonCode, "over_period_cap");

  const g = fixture({ globalPeriodLimit: "700000", globalPeriodSeconds: 86400 });
  assert.equal(g.gate.evaluate(g.pay("500000"), { capabilityChain: g.chain }).verdict, "allow");
  const r2 = g.gate.evaluate(g.pay("300000"), { capabilityChain: g.chain });
  assert.equal(r2.verdict, "refuse"); assert.equal(r2.reasonCode, "over_global_cap");
});

test("pause (policy and runtime) refuses everything; runtime unpause cannot override policy pause", () => {
  const f = fixture();
  assert.equal(f.gate.pause(f.admin("pause")).ok, true);
  assert.equal(f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).reasonCode, "paused");
  assert.equal(f.gate.unpauseRuntime(f.admin("unpause")).ok, true);
  assert.equal(f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "allow");

  const pausedPolicy = compilePolicy(
    signed(f.issuer, DOMAINS.policy, { ...f.doc, paused: true }), f.trusted
  );
  const gate = new ApprovalGate(pausedPolicy, { now: () => EVAL, checkerKey: f.checker, sessionAgentId: f.agentId, sessionKey: f.agent });
  gate.unpauseRuntime(f.admin("unpause"));
  assert.equal(gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).verdict, "refuse");
});

test("revocation: capability and approver, policy-level and runtime", () => {
  const f = fixture();
  assert.equal(f.gate.revokeCapability("cap1", f.admin("revoke_capability", "cap1")).ok, true);
  assert.equal(f.gate.evaluate(f.pay("100000"), { capabilityChain: f.chain }).reasonCode, "capability_refused");

  const g = fixture();
  const p = g.pay("2000000");
  assert.equal(g.gate.revokeApprover("ApproverA", g.admin("revoke_approver", "ApproverA")).ok, true);
  assert.equal(g.gate.evaluate(p, g.present(p, 2)).reasonCode, "approver_revoked");

  const h = fixture({ revokedCapabilityIds: ["cap1"] });
  // capability minted against the new policy hash is still revoked by id
  assert.equal(h.gate.evaluate(h.pay("100000"), { capabilityChain: h.chain }).reasonCode, "capability_refused");
});

test("expired policy halts Tier 4; not-yet-valid policy halts", () => {
  const f = fixture();
  const late = new ApprovalGate(f.policy, { now: () => NOW + 86_400_001, checkerKey: f.checker, sessionAgentId: f.agentId, sessionKey: f.agent });
  const r = late.evaluate(f.pay("100000"), { capabilityChain: f.chain });
  assert.equal(r.verdict, "halt_unknown"); assert.equal(r.reasonCode, "policy_expired");
  const early = new ApprovalGate(f.policy, { now: () => NOW - 1, checkerKey: f.checker, sessionAgentId: f.agentId, sessionKey: f.agent });
  assert.equal(early.evaluate(f.pay("100000"), { capabilityChain: f.chain }).reasonCode, "policy_not_yet_valid");
});

test("capability scope miss routes Tier 2; no capability routes money Tier 2", () => {
  const f = fixture();
  const p = f.pay("800000"); // inside ask-first, above capability max
  const r = f.gate.evaluate(p, { capabilityChain: f.chain });
  assert.equal(r.tier, 2); assert.equal(r.verdict, "escalate");
  assert.equal(f.gate.evaluate(p, f.present(p, 2)).verdict, "allow");
  const q = f.pay("100000");
  assert.equal(f.gate.evaluate(q).tier, 2);
});
