import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture, NOW, EVAL } from "./fixture.ts";
import { mintCapability } from "../src/capability.ts";
import {
  actionHashOf, approvalRenderingFor, CLOCK_FLOOR_WARNING_ACK,
  MAX_RENDERING_CHARS, signAdmin, signClockFloorCoSignature,
  type Proposal,
} from "../src/gate.ts";

/* Reverse-audit pass 3 fix regressions: N1 checkpoint-at-poisoned-time
 * floor/refill, N2 WYSIWYS rendering bound + payload hash truncation.
 * Synthetic only, TEST keys. */

test("N1: ratchet + issuer checkpoint at poisoned time cannot floor, prune, or refill; recovery still possible", () => {
  let now = EVAL;
  const f = fixture({ expiresAt: NOW + 7 * 86_400_000 }, { now: () => now });
  const chain = [mintCapability(f.issuer,
    { ...f.capDoc, expiresAt: NOW + 7 * 86_400_000 }, { policy: f.policy })];
  // Fill the period cap: 6 x 500000 = 3,000,000 limit.
  for (let i = 0; i < 6; i++)
    assert.equal(f.gate.evaluate(f.pay("500000"), { capabilityChain: chain }).verdict, "allow");
  assert.equal(f.gate.evaluate(f.pay("500000"), { capabilityChain: chain }).reasonCode,
    "over_period_cap");
  // Ratchet the host clock +25h in 3,500s steps, committing a read each
  // step (probe A3 chain: high-water ends at the poisoned time).
  while (now < EVAL + 90_000_000) {
    now += 3_500_000;
    f.gate.evaluate(f.read(), { capabilityChain: chain });
  }
  const poisoned = now;
  const ckptDoc = (nonce: string, warningAck?: string) => signAdmin(f.issuer, {
    v: 1, action: "clock_checkpoint", target: String(poisoned),
    policyHash: f.policy.policyHash, nonce,
    issuedAt: poisoned - 1000, expiresAt: poisoned + 300_000,
    ...(warningAck !== undefined ? { warningAck } : {}) });
  // Automated host-clock checkpoint, issuer-only, no ack: refused.
  const noAck = f.gate.checkpointClock(poisoned, ckptDoc("n1-ck-1"));
  assert.equal(noAck.ok, false, noAck.reason);
  assert.match(noAck.reason, /WARNING_ACK|automated host-clock/);
  // Issuer-only even with the warning ack: refused (dual required).
  const issuerOnly = f.gate.checkpointClock(poisoned,
    ckptDoc("n1-ck-2", CLOCK_FLOOR_WARNING_ACK));
  assert.equal(issuerOnly.ok, false, issuerOnly.reason);
  assert.match(issuerOnly.reason, /dual issuer\+approver/);
  // Co-signature over the wrong explicit floor value: refused.
  const wrongTargetCo = signClockFloorCoSignature(f.approver, { v: 1,
    action: "clock_checkpoint_cosign", approver: "ApproverA",
    policyHash: f.policy.policyHash, target: String(poisoned - 1000),
    adminNonce: "n1-ck-3", warningAck: CLOCK_FLOOR_WARNING_ACK,
    issuedAt: poisoned - 1000, expiresAt: poisoned + 300_000 });
  const wrongTarget = f.gate.checkpointClock(poisoned,
    ckptDoc("n1-ck-3", CLOCK_FLOOR_WARNING_ACK), wrongTargetCo);
  assert.equal(wrongTarget.ok, false, wrongTarget.reason);
  // Recovery used as a checkpoint substitute at the poisoned time,
  // issuer-only: refused (floor advance beyond one skew step is dual).
  const recoveryPoison = f.gate.recoverClock(poisoned, signAdmin(f.issuer, {
    v: 1, action: "clock_recovery", target: String(poisoned),
    policyHash: f.policy.policyHash, nonce: "n1-rec-poison",
    issuedAt: poisoned - 1000, expiresAt: poisoned + 300_000 }));
  assert.equal(recoveryPoison.ok, false, recoveryPoison.reason);
  assert.match(recoveryPoison.reason, /dual issuer\+approver/);
  // A decision at the poisoned time must not prune the spend history:
  // the floor never advanced.
  f.gate.evaluate(f.read(), { capabilityChain: chain });
  assert.equal(f.gate.exportState().priorSpendEvents
    .filter((e) => e.action === "pay_tool").length, 6,
    "pay spend retained: poisoned checkpoint did not floor/prune");
  // Real clock restored: issuer recovery to real time still possible.
  now = EVAL + 2000;
  const recovery = f.gate.recoverClock(EVAL + 2000, signAdmin(f.issuer, {
    v: 1, action: "clock_recovery", target: String(EVAL + 2000),
    policyHash: f.policy.policyHash, nonce: "n1-rec-real",
    issuedAt: EVAL + 1000, expiresAt: EVAL + 300_000 }));
  assert.equal(recovery.ok, true, recovery.reason);
  // Cap did not refill: seconds of real time elapsed, period cap full.
  const pay = f.gate.evaluate(f.pay("500000"), { capabilityChain: chain });
  assert.equal(pay.verdict, "refuse");
  assert.equal(pay.reasonCode, "over_period_cap");
});

test("N1: dual-signed checkpoint works; replay and revoked co-signer refuse; large recovery advance is dual-only", () => {
  let now = EVAL;
  const f = fixture({}, { now: () => now });
  assert.equal(f.gate.evaluate(f.read(), { capabilityChain: f.chain }).verdict, "allow");
  now = EVAL + 60_000;
  const doc = signAdmin(f.issuer, { v: 1, action: "clock_checkpoint",
    target: String(now), policyHash: f.policy.policyHash, nonce: "n1-ck-ok",
    issuedAt: now - 1000, expiresAt: now + 300_000,
    warningAck: CLOCK_FLOOR_WARNING_ACK });
  const co = signClockFloorCoSignature(f.approver, { v: 1,
    action: "clock_checkpoint_cosign", approver: "ApproverA",
    policyHash: f.policy.policyHash, target: String(now),
    adminNonce: "n1-ck-ok", warningAck: CLOCK_FLOOR_WARNING_ACK,
    issuedAt: now - 1000, expiresAt: now + 300_000 });
  assert.equal(f.gate.checkpointClock(now, doc, co).ok, true);
  // Replay of the same dual pair: issuer nonce burned.
  assert.equal(f.gate.checkpointClock(now, doc, co).ok, false);
  // Floor really advanced: recovery below it refuses.
  const below = f.gate.recoverClock(EVAL, signAdmin(f.issuer, {
    v: 1, action: "clock_recovery", target: String(EVAL),
    policyHash: f.policy.policyHash, nonce: "n1-rec-below",
    issuedAt: now - 1000, expiresAt: now + 300_000 }));
  assert.equal(below.ok, false, below.reason);

  // Runtime-revoked approver cannot co-sign a floor advance.
  let now2 = EVAL;
  const g = fixture({}, { now: () => now2 });
  g.gate.evaluate(g.read(), { capabilityChain: g.chain });
  assert.equal(g.gate.revokeApprover("ApproverA", g.admin("revoke_approver", "ApproverA")).ok, true);
  now2 = EVAL + 60_000;
  const doc2 = signAdmin(g.issuer, { v: 1, action: "clock_checkpoint",
    target: String(now2), policyHash: g.policy.policyHash, nonce: "n1-ck-rev",
    issuedAt: now2 - 1000, expiresAt: now2 + 300_000,
    warningAck: CLOCK_FLOOR_WARNING_ACK });
  const co2 = signClockFloorCoSignature(g.approver, { v: 1,
    action: "clock_checkpoint_cosign", approver: "ApproverA",
    policyHash: g.policy.policyHash, target: String(now2),
    adminNonce: "n1-ck-rev", warningAck: CLOCK_FLOOR_WARNING_ACK,
    issuedAt: now2 - 1000, expiresAt: now2 + 300_000 });
  const revoked = g.gate.checkpointClock(now2, doc2, co2);
  assert.equal(revoked.ok, false, revoked.reason);
  assert.match(revoked.reason, /runtime-revoked/);

  // Large recovery advance (idle gate, +2d): issuer-only refused,
  // dual + warning ack accepted.
  let now3 = EVAL;
  const h = fixture({ expiresAt: NOW + 7 * 86_400_000 }, { now: () => now3 });
  h.gate.evaluate(h.read(), { capabilityChain: h.chain });
  now3 = EVAL + 2 * 86_400_000;
  const recDoc = (nonce: string, warningAck?: string) => signAdmin(h.issuer, {
    v: 1, action: "clock_recovery", target: String(now3),
    policyHash: h.policy.policyHash, nonce,
    issuedAt: now3 - 1000, expiresAt: now3 + 300_000,
    ...(warningAck !== undefined ? { warningAck } : {}) });
  assert.equal(h.gate.recoverClock(now3, recDoc("n1-rec-big-1")).ok, false);
  const recCo = signClockFloorCoSignature(h.approver, { v: 1,
    action: "clock_recovery_cosign", approver: "ApproverA",
    policyHash: h.policy.policyHash, target: String(now3),
    adminNonce: "n1-rec-big-2", warningAck: CLOCK_FLOOR_WARNING_ACK,
    issuedAt: now3 - 1000, expiresAt: now3 + 300_000 });
  const bigRecovery = h.gate.recoverClock(now3,
    recDoc("n1-rec-big-2", CLOCK_FLOOR_WARNING_ACK), recCo);
  assert.equal(bigRecovery.ok, true, bigRecovery.reason);
});

test("N2: max-size args rendering hard-caps at 6000 chars and always carries the payload hash line", () => {
  const f = fixture();
  const render = (p: Proposal) => approvalRenderingFor({ proposal: p,
    effectiveEffects: ["money"], tier: 2, expiresAt: EVAL + 300_000,
    approver: "ApproverA", policy: f.policy, evidence: [],
    capabilityChainHash: "a".repeat(64), capabilityTierCeiling: 1 });
  // Probe D3 shape: 40 args x 200 chars (previously 6,022 chars with
  // the Payload hash line truncated off entirely).
  const args: Record<string, unknown> = {};
  for (let i = 0; i < 40; i++) args[`arg${String(i).padStart(2, "0")}`] = "x".repeat(200);
  const p: Proposal = { agentId: f.agentId, callId: "n2-1", tool: "paid_api",
    action: "pay_tool", effect: "money", args,
    amount: "200000", mint: "Mint", recipient: "PayeeA" };
  const rendering = render(p);
  assert.ok(rendering.length <= MAX_RENDERING_CHARS,
    `rendering hard cap: ${rendering.length} <= ${MAX_RENDERING_CHARS}`);
  assert.ok(rendering.includes(`Payload hash: ${actionHashOf(p)}`),
    "payload hash line present under truncation");
  assert.ok(rendering.includes("Args hash (full args):"), rendering.slice(0, 2000));
  assert.match(rendering, /\[rendering truncated to 6000 chars; full rendering hash [0-9a-f]{64}\]$/);
  // Even larger shapes: 32 args with huge values, huge recipient and
  // approver strings. Payload hash still present, cap still hard.
  const args2: Record<string, unknown> = {};
  for (let i = 0; i < 32; i++) args2[`k${i}`] = "y".repeat(60_000);
  const p2: Proposal = { ...p, callId: "n2-2", args: args2,
    recipient: "R".repeat(5000) };
  const rendering2 = approvalRenderingFor({ proposal: p2,
    effectiveEffects: ["money"], tier: 2, expiresAt: EVAL + 300_000,
    approver: "A".repeat(5000), policy: f.policy, evidence: [],
    capabilityChainHash: "a".repeat(64), capabilityTierCeiling: 1 });
  assert.ok(rendering2.length <= MAX_RENDERING_CHARS,
    `rendering hard cap (huge): ${rendering2.length}`);
  assert.ok(rendering2.includes(`Payload hash: ${actionHashOf(p2)}`),
    "payload hash line present (huge shape)");
});
