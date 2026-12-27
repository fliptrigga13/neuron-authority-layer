/** Synthetic end-to-end approver demo (yard only, in-process).
 * Agent submits Tier 2 pay -> queued -> approver fetches rendering,
 * signs challenge locally -> gateway executes exact snapshot once.
 * Run: node scripts/approver-demo.ts */
import { DOMAINS, signed } from "../src/keys.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { AutonomousGateway, compileAutonomousEnvelope,
  signAutonomousEnvelope } from "../src/autonomous.ts";
import { ApproverGateway, signApproverDecision } from "../src/approver-gateway.ts";
import { fixture, NOW, EVAL } from "../test/fixture.ts";

const clock = { t: EVAL };
const f = fixture({}, { now: () => clock.t, session: false });
const envelope = compileAutonomousEnvelope(signAutonomousEnvelope(f.issuer, {
  v: 1, issuer: f.issuer.name, agentId: f.agentId, policyHash: f.policy.policyHash,
  epoch: 1, issuedAt: NOW, expiresAt: NOW + 3600_000, autoTierCeiling: 1,
  actions: ["read", "pay_tool", "send_message", "export_data", "write_doc"],
  budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
    perActionDebitCapMilli: 60_000, amountUnitBaseUnits: "100000",
    baseDebitMilli: { tier0: 100, tier1: 1000, tier2: 5000 }, noveltyDebitMilli: 2000 },
  anomaly: { velocityWindowMs: 60_000, velocityMaxAutoActions: 100,
    refusalWindowMs: 60_000, refusalMax: 100, churnWindowMs: 60_000,
    churnMaxNewRecipients: 100, spikeFactor: 5, spikeMinAmount: "2000000" },
  maxClockSkewMs: 3600_000, executionTokenTtlMs: 300_000, maxDelegationDepth: 2,
  askFirstAutoGranted: true,
}), f.policy);
const gateway = new AutonomousGateway(f.gate, envelope,
  { now: () => clock.t, checkerKey: f.checker });
const core = new ApproverGateway(f.gate, gateway,
  { checkerKey: f.checker, now: () => clock.t });
const cap2Doc: CapabilityDoc = { ...f.capDoc, id: "cap2", maxAmount: "5000000",
  tierCeiling: 2, delegationDepthRemaining: 2 };
delete (cap2Doc as Record<string, unknown>).recipients;
const chain2 = [mintCapability(f.issuer, cap2Doc, { policy: f.policy })];

const p = f.pay("2000000");
const submit = core.submit(p, { capabilityChain: chain2,
  presenterProof: f.proofFor(p, f.agent, chain2) });
console.log("submit:", submit.state, submit.reasonCode, submit.pendingId);
const detail = core.showPending(submit.pendingId!, signApproverDecision(f.approver, {
  v: 1, decision: "fetch", approver: "ApproverA", pendingId: submit.pendingId,
  payloadHash: null, renderingHash: null, policyHash: f.policy.policyHash,
  nonce: "demo-fetch", issuedAt: clock.t - 1000, expiresAt: clock.t + 60_000 }));
if (!("rendering" in detail)) throw new Error(JSON.stringify(detail));
console.log("\n--- rendering shown to approver ---\n" + detail.rendering + "\n---");
const token = { ...signed(f.approver, DOMAINS.approval, detail.challenge),
  signer: "ApproverA" };
const decision = core.approve(submit.pendingId!, token);
console.log("approve:", decision.state, decision.reasonCode);
console.log("executions:", gateway.executions().length);
console.log("receipt chain ok:", core.verifyReceiptChain().ok);
if (decision.state !== "EXECUTED" || gateway.executions().length !== 1)
  process.exit(1);
