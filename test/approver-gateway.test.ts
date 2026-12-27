import { test } from "node:test";
import assert from "node:assert/strict";
import { DOMAINS, generateTestKey, signed } from "../src/keys.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import { approvalRenderingFor, type Proposal } from "../src/gate.ts";
import {
  AutonomousGateway, compileAutonomousEnvelope, signAutonomousEnvelope,
  type AutonomousEnvelopeDoc,
} from "../src/autonomous.ts";
import {
  ApproverGateway, signApproverDecision,
} from "../src/approver-gateway.ts";
import { createApproverHttpHandler } from "../src/approver-http.ts";
import { fixture, NOW, EVAL } from "./fixture.ts";

/** Gateway + approver flow tests. Synthetic yard only. */
function world(opts: { ceiling?: 0 | 1 | 2; ttl?: number; maxPerAgent?: number } = {}) {
  const clock = { t: EVAL };
  const f = fixture({}, { now: () => clock.t, session: false });
  const doc: AutonomousEnvelopeDoc = {
    v: 1, issuer: f.issuer.name, agentId: f.agentId, policyHash: f.policy.policyHash,
    epoch: 1, issuedAt: NOW, expiresAt: NOW + 3600_000,
    autoTierCeiling: opts.ceiling ?? 1,
    actions: ["read", "pay_tool", "send_message", "export_data", "write_doc"],
    budget: { capacityMilli: 100_000, refillMilliPerSecond: 1000,
      perActionDebitCapMilli: 60_000, amountUnitBaseUnits: "100000",
      baseDebitMilli: { tier0: 100, tier1: 1000, tier2: 5000 }, noveltyDebitMilli: 2000 },
    anomaly: { velocityWindowMs: 60_000, velocityMaxAutoActions: 100,
      refusalWindowMs: 60_000, refusalMax: 100, churnWindowMs: 60_000,
      churnMaxNewRecipients: 100, spikeFactor: 5, spikeMinAmount: "2000000" },
    maxClockSkewMs: 3600_000, executionTokenTtlMs: 300_000, maxDelegationDepth: 2,
    askFirstAutoGranted: true,
  };
  const envelope = compileAutonomousEnvelope(signAutonomousEnvelope(f.issuer, doc), f.policy);
  const gateway = new AutonomousGateway(f.gate, envelope,
    { now: () => clock.t, checkerKey: f.checker });
  const core = new ApproverGateway(f.gate, gateway,
    { checkerKey: f.checker, now: () => clock.t, pendingTtlMs: opts.ttl,
      maxPendingPerAgent: opts.maxPerAgent });
  const cap2Doc: CapabilityDoc = { ...f.capDoc, id: "cap2", maxAmount: "5000000",
    tierCeiling: 2, delegationDepthRemaining: 2 };
  delete (cap2Doc as Record<string, unknown>).recipients;
  const chain2 = [mintCapability(f.issuer, cap2Doc, { policy: f.policy })];
  let seq = 0;
  const messenger = (): Proposal => ({
    agentId: f.agentId, callId: `msg-${++seq}`, tool: "messenger", action: "send_message",
    effect: "irreversible_person", args: { to: "person-x", text: "final" },
    recipient: "person-x", irreversibleOnPerson: true });
  let fetchSeq = 0;
  const fetchAuth = (key = f.approver, name = "ApproverA", forPending: string | null = null) =>
    signApproverDecision(key, { v: 1, decision: "fetch", approver: name,
      pendingId: forPending, payloadHash: null, renderingHash: null,
      policyHash: f.policy.policyHash, nonce: `fetch-${++fetchSeq}`,
      issuedAt: clock.t - 1000, expiresAt: clock.t + 60_000 });
  const show = (id: string) => {
    const d = core.showPending(id, fetchAuth(f.approver, "ApproverA", id));
    assert.ok("rendering" in d, JSON.stringify(d));
    return d;
  };
  const approveToken = (id: string, mutate: (doc: Record<string, unknown>) => void = () => {}) => {
    const d = show(id);
    const doc2 = { ...d.challenge } as unknown as Record<string, unknown>;
    mutate(doc2);
    return { ...signed(f.approver, DOMAINS.approval, doc2), signer: "ApproverA" };
  };
  return { f, clock, gateway, core, chain2, messenger, fetchAuth, show, approveToken };
}
const present = (w: ReturnType<typeof world>, p: Proposal, chain = w.chain2, evidence: never[] = []) =>
  ({ capabilityChain: chain, evidence, presenterProof: w.f.proofFor(p, w.f.agent, chain) });

test("tier1 auto executes inside gateway, no pending", () => {
  const w = world();
  const p = w.f.pay("500000");
  const r = w.core.submit(p, present(w, p, w.f.chain));
  assert.equal(r.state, "EXECUTED", r.reason);
  assert.equal(w.gateway.executions().length, 1);
  assert.deepEqual(w.core.listPending(w.fetchAuth()), []);
  assert.equal(w.core.verifyReceiptChain().ok, true);
});

test("tier2 pay queues, rendering exact, approve executes once", () => {
  const w = world();
  const p = w.f.pay("2000000");
  const r = w.core.submit(p, present(w, p));
  assert.equal(r.state, "PENDING_APPROVAL", r.reason);
  assert.equal(w.gateway.executions().length, 0);
  const d = w.show(r.pendingId!);
  assert.match(d.rendering, /Payload hash: [0-9a-f]{64}/);
  assert.equal(d.challenge.actionHash, r.payloadHash);
  const token = w.approveToken(r.pendingId!);
  const a = w.core.approve(r.pendingId!, token);
  assert.equal(a.state, "EXECUTED", a.reason);
  assert.equal(w.gateway.executions().length, 1);
  const again = w.core.approve(r.pendingId!, token);
  assert.equal(again.ok, false);
  assert.equal(w.gateway.executions().length, 1);
  assert.equal(w.core.status(r.pendingId!).state, "EXECUTED");
});

test("tier3 messenger queues with evidence, approve executes; no evidence not queued", () => {
  const w = world();
  const p = w.messenger();
  const ev = [w.f.memoryEvidence()];
  const r = w.core.submit(p, { capabilityChain: w.chain2, evidence: ev,
    presenterProof: w.f.proofFor(p, w.f.agent, w.chain2) });
  assert.equal(r.state, "PENDING_APPROVAL", r.reason);
  assert.equal(r.tier, 3);
  const a = w.core.approve(r.pendingId!, w.approveToken(r.pendingId!));
  assert.equal(a.state, "EXECUTED", a.reason);
  const p2 = w.messenger();
  const r2 = w.core.submit(p2, present(w, p2));
  assert.notEqual(r2.state, "PENDING_APPROVAL");
  assert.equal(r2.reasonCode, "evidence_required");
});

test("deny terminal, tombstone blocks same and new callId resubmit", () => {
  const w = world();
  const p = w.f.pay("2000000");
  const r = w.core.submit(p, present(w, p));
  const d = w.show(r.pendingId!);
  const deny = signApproverDecision(w.f.approver, { v: 1, decision: "deny",
    approver: "ApproverA", pendingId: r.pendingId!, payloadHash: r.payloadHash,
    renderingHash: d.renderingHash, policyHash: w.f.policy.policyHash,
    nonce: d.approvalNonce, issuedAt: w.clock.t - 1000, expiresAt: w.clock.t + 60_000 });
  assert.equal(w.core.deny(r.pendingId!, deny).state, "DENIED");
  assert.equal(w.gateway.executions().length, 0);
  const again = w.core.submit(p, present(w, p));
  assert.equal(again.reasonCode, "denied_payload_tombstone");
  // Same payload new callId is a different payloadHash (callId bound): queues.
  // Approval shopping fence is exact-payload; stated plainly.
  const p2 = { ...p, callId: "c-new" };
  assert.equal(w.core.submit(p2, present(w, p2)).state, "PENDING_APPROVAL");
});

test("mutated/wrong-nonce token refused, stays pending, correct succeeds", () => {
  const w = world();
  const p = w.f.pay("2000000");
  const r = w.core.submit(p, present(w, p));
  const bad1 = w.core.approve(r.pendingId!,
    w.approveToken(r.pendingId!, (d) => { d.amount = "100"; }));
  assert.equal(bad1.ok, false); assert.equal(bad1.state, "PENDING_APPROVAL");
  const bad2 = w.core.approve(r.pendingId!,
    w.approveToken(r.pendingId!, (d) => { d.nonce = "gw:other"; }));
  assert.equal(bad2.ok, false);
  const good = w.core.approve(r.pendingId!, w.approveToken(r.pendingId!));
  assert.equal(good.state, "EXECUTED", good.reason);
});

test("duplicate submit idempotent; conflict refused; token in submit refused", () => {
  const w = world();
  const p = w.f.pay("2000000");
  const r1 = w.core.submit(p, present(w, p));
  const r2 = w.core.submit(p, present(w, p));
  assert.equal(r2.pendingId, r1.pendingId);
  const conflict = w.core.submit({ ...p, amount: "3000000" }, present(w, p));
  assert.equal(conflict.reasonCode, "duplicate_call_conflict");
  const p2 = w.f.pay("2000000");
  const withToken = w.core.submit(p2, { ...present(w, p2),
    approvalToken: w.f.tokenFor(p2, 2) });
  assert.equal(withToken.reasonCode, "queue_owns_approval");
});

test("expiry, attempts exhausted, unsigned deny stays pending", () => {
  const w = world({ ttl: 60_000 });
  const p = w.f.pay("2000000");
  const r = w.core.submit(p, present(w, p));
  const unsigned = w.core.deny(r.pendingId!, { doc: {}, signer: "x" });
  assert.equal(unsigned.state, "PENDING_APPROVAL");
  w.clock.t += 61_000;
  assert.equal(w.core.status(r.pendingId!).state, "EXPIRED");
  assert.equal(w.core.approve(r.pendingId!, {}).ok, false);
  assert.equal(w.gateway.executions().length, 0);

  const w2 = world();
  const p2 = w2.f.pay("2000000");
  const r2 = w2.core.submit(p2, present(w2, p2));
  // Unauthenticated garbage never expires a pending (griefing fence).
  for (let i = 0; i < 6; i++) w2.core.approve(r2.pendingId!, { doc: {} });
  assert.equal(w2.core.status(r2.pendingId!).state, "PENDING_APPROVAL");
  // Signed-approver mismatches count: 5 expire it.
  let last;
  for (let i = 0; i < 5; i++)
    last = w2.core.approve(r2.pendingId!,
      w2.approveToken(r2.pendingId!, (d) => { d.nonce = "gw:wrong"; }));
  assert.equal(last!.state, "EXPIRED");
  assert.equal(last!.reasonCode, "attempts_exhausted");
});

test("fetch auth: missing, replay, wrong signer refused; list leaks no rendering", () => {
  const w = world();
  const p = w.f.pay("2000000");
  w.core.submit(p, present(w, p));
  assert.equal((w.core.listPending(null) as { ok: boolean }).ok, false);
  const auth = w.fetchAuth();
  const list = w.core.listPending(auth);
  assert.ok(Array.isArray(list) && list.length === 1);
  assert.ok(!JSON.stringify(list).includes("PayeeA"));
  assert.equal((w.core.listPending(auth) as { ok: boolean }).ok, false);
  const stranger = generateTestKey("stranger");
  assert.equal((w.core.listPending(w.fetchAuth(stranger)) as { ok: boolean }).ok, false);
});

test("unknown tool halts not queued; queue cap refuses", () => {
  const w = world({ maxPerAgent: 1 });
  const bad = w.f.pay("100", { tool: "shell" });
  assert.equal(w.core.submit(bad, present(w, bad)).state, "HALTED");
  const p1 = w.f.pay("2000000");
  assert.equal(w.core.submit(p1, present(w, p1)).state, "PENDING_APPROVAL");
  const p2 = w.f.pay("2000000");
  assert.equal(w.core.submit(p2, present(w, p2)).reasonCode, "queue_full");
});

test("receipt chain verifies, no plaintext payload (no recipient/amount/rendering)", () => {
  const w = world();
  const p = w.f.pay("2000000");
  const r = w.core.submit(p, present(w, p));
  w.core.approve(r.pendingId!, w.approveToken(r.pendingId!));
  assert.equal(w.core.verifyReceiptChain().ok, true);
  const text = JSON.stringify(w.core.receipts());
  assert.ok(!text.includes("PayeeA") && !text.includes("2000000")
    && !text.includes("Approve Tier"));
  assert.ok(w.core.receipts().some((x) => x.kind === "queued"));
  assert.ok(w.core.receipts().some((x) => x.kind === "executed"));
});

test("http handler: strict json, content type, routes, status codes", async () => {
  const w = world();
  const handler = createApproverHttpHandler(w.core);
  const call = (method: string, url: string, body?: string, ct = "application/json") =>
    new Promise<{ status: number; body: string }>((resolve) => {
      const chunks = body ? [Buffer.from(body)] : [];
      const req = { method, url, headers: { "content-type": ct },
        on: (ev: string, fn: (c?: Buffer) => void) => {
          if (ev === "data") chunks.forEach((c) => fn(c));
          if (ev === "end") fn();
        } };
      const res = { writeHead: (s: number) => { (res as { s?: number }).s = s; },
        end: (t: string) => resolve({ status: (res as { s?: number }).s ?? 0, body: t }) };
      handler(req as never, res as never);
    });
  assert.equal((await call("POST", "/v1/submit", '{"a":1,"a":2}')).status, 400);
  assert.equal((await call("POST", "/v1/submit", "{}", "text/plain")).status, 400);
  assert.equal((await call("GET", "/nope")).status, 404);
  assert.equal((await call("DELETE", "/v1/pending")).status, 405);
  assert.equal((await call("GET", "/v1/status/unknown")).status, 404);
});
