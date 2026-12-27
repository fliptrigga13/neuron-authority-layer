import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildBatch, checkReceiptProof, makeHeadPin, nextChain, proveReceipt,
  validateNeuronReceipt, type ModelCallReceipt, type PaymentReceipt, type ToolCallReceipt,
} from "../src/neuron.ts";
import { evidenceFromNeuronReceipt } from "../src/evidence.ts";
import { proposalFromPaymentReceipt, proposalFromToolReceipt } from "../src/gate.ts";
import { makeBundle, verifyApprovalLog, verifyBundle } from "../src/verify.ts";
import { createGateHandler } from "../src/plugin.ts";
import { hashJson } from "../src/canonical.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

function populatedGate() {
  const f = fixture();
  f.gate.evaluate(f.pay("200000"), { capabilityChain: f.chain }); // tier1 allow
  const p = f.pay("2000000");
  f.gate.evaluate(p, { capabilityChain: f.chain }); // escalate
  f.gate.evaluate(p, f.present(p, 2)); // tier2 allow
  f.gate.evaluate({ agentId: f.agentId, callId: "9", tool: "shell", action: "exec", effect: "write_reversible", args: {} }); // halt
  return f;
}

test("receipts batch in Neuron shape, Merkle proof verifies, chain advances, log + pin verify", () => {
  const f = populatedGate();
  const batch = buildBatch(f.gate.receipts);
  assert.equal(batch.leafCount, 4);
  for (let i = 0; i < 4; i++) assert.ok(checkReceiptProof(proveReceipt(batch, 0, i)), `proof ${i}`);
  const chainValue = nextChain(Buffer.alloc(32), 0, batch);
  assert.equal(chainValue.length, 32);
  const pin = makeHeadPin(f.gate.receipts);
  const check = verifyApprovalLog(f.gate.receipts, f.policy, { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex, pinnedPolicyHash: f.policy.policyHash });
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.pinChecked, true);
});

test("tamper, drop, reorder, truncation, extension all detected against head pin", () => {
  const f = populatedGate();
  const pin = makeHeadPin(f.gate.receipts);

  const tampered = f.gate.receipts.map((r) => ({ ...r }));
  tampered[2] = { ...tampered[2], approver: undefined };
  assert.equal(verifyApprovalLog(tampered, f.policy, { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex }).ok, false, "tamper");

  const dropped = f.gate.receipts.filter((_, i) => i !== 1);
  assert.equal(verifyApprovalLog(dropped, f.policy, { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex }).ok, false, "drop");

  const reordered = [...f.gate.receipts];
  [reordered[1], reordered[2]] = [reordered[2], reordered[1]];
  assert.equal(verifyApprovalLog(reordered, f.policy, { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex }).ok, false, "reorder");

  const truncated = f.gate.receipts.slice(0, 3);
  const truncCheck = verifyApprovalLog(truncated, f.policy, { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex });
  assert.equal(truncCheck.ok, false, "truncation vs pin");
  assert.ok(truncCheck.problems.some((p) => p.includes("pin")), truncCheck.problems.join(";"));
  // Round 2: without pins the log is unverified, never ok
  assert.equal(verifyApprovalLog(truncated, f.policy).ok, false);
  assert.equal(verifyApprovalLog(truncated, f.policy).pinChecked, false);

  const extended = [...f.gate.receipts, { ...f.gate.receipts[3], callId: "extra" }];
  assert.equal(verifyApprovalLog(extended, f.policy, { pin, pinnedCheckerPublicKeyHex: f.checker.publicKeyHex }).ok, false, "extension");
});

test("offline bundle reproduces Tier 2 allow and Tier 4 halt; tampered bundle fails", () => {
  const f = fixture();
  const p = f.pay("2000000");
  const presented = f.present(p, 2);
  const result = f.gate.evaluate(p, presented);
  assert.equal(result.verdict, "allow");
  const bundle = makeBundle({ signedPolicy: f.signedPolicy, evaluatedAt: EVAL, result, disclosePlaintext: true });
  const check = verifyBundle(bundle, f.pins);
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.reproducedVerdict, "allow");

  const tamperedBundle = {
    ...bundle,
    proposal: { ...p, amount: "3000000" },
  };
  assert.equal(verifyBundle(tamperedBundle, f.pins).ok, false);

  const haltProposal = { agentId: f.agentId, callId: "h", tool: "shell", action: "exec", effect: "write_reversible" as const, args: {} };
  const haltPrior = f.gate.exportState(); // export BEFORE evaluate (documented order)
  const haltResult = f.gate.evaluate(haltProposal);
  const haltBundle = makeBundle({ signedPolicy: f.signedPolicy, evaluatedAt: EVAL, result: haltResult, disclosePlaintext: true, ...haltPrior });
  const haltCheck = verifyBundle(haltBundle, f.pins);
  assert.equal(haltCheck.ok, true, haltCheck.problems.join("; "));
  assert.equal(haltCheck.reproducedVerdict, "halt_unknown");
  assert.equal(haltCheck.reproducedTier, 4);
});

test("synthetic Neuron Model/Tool/Payment receipts validate, adapt, and become evidence", () => {
  const f = fixture();
  const model: ModelCallReceipt = {
    v: 1, kind: "model", agentId: hashJson("agent"), callId: "m1",
    startedAt: NOW, completedAt: NOW + 500, provider: "synthetic", model: "synthetic-1",
    requestHash: hashJson("req"), outputHash: hashJson("out"),
  };
  const tool: ToolCallReceipt = {
    v: 1, kind: "tool", agentId: hashJson("agent"), callId: "t1",
    startedAt: NOW, completedAt: NOW + 600, tool: "paid_api",
    argsHash: hashJson({ endpoint: "/x" }), resultHash: hashJson("res"), ok: true,
    payment: { amount: "200000", mint: "Mint", destination: "PayeeA" },
  };
  const payment: PaymentReceipt = {
    v: 1, kind: "payment", agentId: hashJson("agent"), callId: "p1",
    startedAt: NOW, completedAt: NOW + 700, tool: "paid_api",
    argsHash: hashJson({ endpoint: "/x" }), amount: "200000", mint: "Mint", destination: "PayeeA",
  };
  for (const r of [model, tool, payment]) assert.equal(validateNeuronReceipt(r), null);
  assert.notEqual(validateNeuronReceipt({ ...payment, amount: "1.5" }), null);
  assert.notEqual(validateNeuronReceipt({ ...model, outputHash: "zz" }), null);
  assert.notEqual(validateNeuronReceipt({ ...tool, kind: "mystery" }), null);

  const ev = evidenceFromNeuronReceipt(model, EVAL + 600_000, f.evidenceIssuer, "TEST evidence issuer");
  assert.equal(ev.kind, "model");

  const fromPayment = proposalFromPaymentReceipt(payment, "pay_tool", { endpoint: "/x" }, model);
  assert.equal(f.gate.evaluate(fromPayment, { capabilityChain: f.chain }).verdict, "allow");
  const fromTool = proposalFromToolReceipt(tool, "pay_tool", "money", { endpoint: "/x" }, { modelReceipt: model });
  assert.equal(f.gate.evaluate(fromTool, { capabilityChain: f.chain }).verdict, "allow");

  // mixed batch: neuron receipts + approval receipts share one Merkle batch
  const batch = buildBatch([model, tool, payment, ...f.gate.receipts]);
  assert.equal(batch.leafCount, 5);
  assert.ok(checkReceiptProof(proveReceipt(batch, 0, 4)));
});

test("plugin handler: bounded tool allows, unknown tool halts with Tier 4 receipt", () => {
  const f = fixture();
  const handler = createGateHandler(f.gate, {
    agentIdHex: f.agentId, agentKey: f.agent, now: () => EVAL,
    tools: { paid_api: { action: "pay_tool", effect: "money", amountArg: "amount", recipientArg: "recipient", mint: "Mint" } },
    capabilityChain: f.chain,
  });
  assert.equal(
    handler({ agentId: f.agentId, sessionId: "s", toolName: "paid_api", toolCallId: "1", args: { amount: "200000", recipient: "PayeeA" } }).allow,
    true
  );
  const before = f.gate.receipts.length;
  const veto = handler({ agentId: f.agentId, sessionId: "s", toolName: "shell", toolCallId: "2", args: { cmd: "ls" } });
  assert.equal(veto.allow, false);
  assert.equal(f.gate.receipts.length, before + 1);
  assert.equal(f.gate.receipts[f.gate.receipts.length - 1].tier, 4);
});
