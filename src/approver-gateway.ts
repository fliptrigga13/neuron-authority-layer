import { randomBytes } from "node:crypto";
import { errorText, hashJson, isCleanString, isHex64, snapshotFreeze, strictKeys } from "./canonical.ts";
import { cloneKeyPair, keyMaterialProblem, signed, signedEnvelopeProblem, verifyDoc,
  type KeyPair, type Signed } from "./keys.ts";
import {
  actionHashOf, approvalRenderingFor, buildCertificate, effectiveEffectsFor, evidenceHashOf,
  type ApprovalGate, type ApprovalTokenDoc, type Presented, type Proposal,
} from "./gate.ts";
import type { AutonomousGateway, AutoResult } from "./autonomous.ts";
import { chainHashOf, type CapabilityDoc } from "./capability.ts";
import type { EvidenceCommitment } from "./evidence.ts";
import type { RiskTier } from "./policy.ts";

/** Gateway + approver flow (synthetic yard).
 * Agent submits to this gateway; auto-allow executes inside
 * AutonomousGateway (execution token never leaves the process);
 * queueable Tier 2/3 escalations enter a pending queue; a named
 * approver fetches the exact WYSIWYS rendering with signed fetch-auth,
 * signs the gateway-assigned challenge (nonce + expiry) locally, and
 * the gateway finalizes synchronously through the full gate again.
 * Signed deny tombstones the exact payload hash.
 * Fences, plain: in-memory pending store (restart expires pendings,
 * fail closed), single named approver (no quorum), localhost HTTP
 * adapter only (approver-http.ts), no TLS, no Neuron integration,
 * no mainnet/money/production claim. Mediation is tested only for
 * this gateway path; a host that lets the agent reach the real tool
 * by another route is outside this proof. Signature binds the
 * rendering; it cannot prove a human read it or held the key. */

export const APPROVER_DOMAINS = {
  decision: "neuron-authority/approver-decision/v1",
  receipt: "neuron-authority/approver-receipt/v1",
} as const;

export interface ApproverDecisionDoc {
  v: 1; decision: "deny" | "fetch"; approver: string;
  pendingId: string | null; payloadHash: string | null;
  renderingHash: string | null; policyHash: string;
  nonce: string; issuedAt: number; expiresAt: number;
}
const DECISION_KEYS = ["v","decision","approver","pendingId","payloadHash",
  "renderingHash","policyHash","nonce","issuedAt","expiresAt"];
export function signApproverDecision(key: KeyPair, doc: ApproverDecisionDoc): Signed<ApproverDecisionDoc> {
  return { ...signed(key, APPROVER_DOMAINS.decision, snapshotFreeze(doc)), signer: doc.approver };
}

export type PendingState = "PENDING_APPROVAL" | "FINALIZING" | "EXECUTED" | "EXECUTION_UNKNOWN"
  | "REFUSED" | "HALTED" | "FINALIZE_REFUSED" | "DENIED" | "EXPIRED";
export interface ApproverReceipt {
  v: 1; seq: number; kind: string; at: number; pendingId: string | null;
  agentIdHash: string | null; callIdHash: string | null; tier: RiskTier | null;
  reasonCode: string; payloadHash: string | null; renderingHash: string | null;
  approver: string | null; gateReceiptHash: string | null;
  autoReceiptHash: string | null; prevHash: string; receiptHash: string;
  signatureHex: string;
}
export interface SubmitResult {
  ok: boolean; state: PendingState | "REJECTED"; reasonCode: string; reason: string;
  pendingId: string | null; tier: RiskTier | null; payloadHash: string | null;
  expiresAt: number | null; approvers: string[]; output?: unknown;
  receiptHash: string;
}
export interface PendingSummary {
  pendingId: string; tier: RiskTier; reasonCode: string; payloadHash: string;
  policyHash: string; createdAt: number; expiresAt: number; approvers: string[];
}
export interface PendingDetail extends PendingSummary {
  rendering: string; renderingHash: string; approvalNonce: string; serverNow: number;
  /** Exact ApprovalTokenDoc the approver signs (issuedAt = serverNow).
   * CLI must verify doc.rendering equals the printed rendering and
   * doc.actionHash equals payloadHash before signing. */
  challenge: ApprovalTokenDoc;
}
export interface DecisionResult {
  ok: boolean; state: PendingState | "REJECTED"; reasonCode: string; reason: string;
  pendingId: string; output?: unknown; receiptHash: string;
}
export interface StatusResult {
  ok: boolean; state: PendingState | "UNKNOWN"; reasonCode: string;
  pendingId: string; tier: RiskTier | null; payloadHash: string | null;
  expiresAt: number | null; output?: unknown; receiptHash: string | null;
}

const QUEUEABLE = new Set([
  "tier3_named_human", "above_auto_ceiling", "approval_required",
  "certificate_required", "budget_exhausted", "debit_above_per_action_cap",
  "tier2_auto_not_covered", "action_not_in_envelope", "envelope_expired",
  "envelope_not_yet_valid",
]);
const GENESIS = "0".repeat(64);

interface Pending {
  id: string; state: PendingState; tier: RiskTier; reasonCode: string;
  proposal: Proposal | null; presented: Presented | null;
  payloadHash: string; createdAt: number; expiresAt: number;
  attempts: number; unauthAttempts: number; output?: unknown; lastReceiptHash: string;
}

export interface ApproverGatewayOptions {
  checkerKey: KeyPair;
  now?: () => number;
  pendingTtlMs?: number;
  maxPendingPerAgent?: number;
  maxPendingGlobal?: number;
  maxDecisionAttempts?: number;
}

export class ApproverGateway {
  #gate: ApprovalGate;
  #gateway: AutonomousGateway;
  #checkerKey: KeyPair;
  #nowFn: () => number;
  #ttl: number; #maxPerAgent: number; #maxGlobal: number; #maxAttempts: number;
  #pending = new Map<string, Pending>();
  #byCall = new Map<string, string>(); // agentId:callId -> pendingId (all states)
  #deniedPayloads = new Set<string>();
  #fetchNonces = new Map<string, number>();
  #receipts: ApproverReceipt[] = [];
  #refusalReceiptWindow = { start: 0, count: 0 };
  #seq = 0;

  constructor(gate: ApprovalGate, gateway: AutonomousGateway, opts: ApproverGatewayOptions) {
    if (!gate || gate.unsignedTestOnly)
      throw new Error("approver gateway refuses an unsigned TEST_ONLY replay gate");
    if (!gateway || gateway.envelope.doc.policyHash !== gate.policyHash)
      throw new Error("approver gateway: autonomous envelope policyHash does not match gate policy");
    const kp = keyMaterialProblem(opts.checkerKey, gate.compiledPolicy.doc.checkerPublicKeyHex);
    if (kp) throw new Error(`approver gateway checker key refused: ${kp}`);
    this.#gate = gate; this.#gateway = gateway;
    this.#checkerKey = cloneKeyPair(opts.checkerKey);
    this.#nowFn = opts.now ?? Date.now;
    this.#ttl = opts.pendingTtlMs ?? 240_000;
    this.#maxPerAgent = opts.maxPendingPerAgent ?? 20;
    this.#maxGlobal = opts.maxPendingGlobal ?? 200;
    this.#maxAttempts = opts.maxDecisionAttempts ?? 5;
    for (const [name, v] of [["pendingTtlMs", this.#ttl], ["maxPendingPerAgent", this.#maxPerAgent],
      ["maxPendingGlobal", this.#maxGlobal], ["maxDecisionAttempts", this.#maxAttempts]] as const)
      if (!Number.isSafeInteger(v) || v <= 0)
        throw new Error(`approver gateway ${name} must be a positive safe integer`);
  }

  #now(): number {
    const t = this.#nowFn();
    return Number.isSafeInteger(t) && t >= 0 ? t : -1;
  }
  #approvers(): string[] {
    const revoked = new Set(this.#gate.runtimeRevocations().revokedApprovers);
    return this.#gate.compiledPolicy.doc.approvers
      .filter((a) => !a.revoked && !revoked.has(a.name)).map((a) => a.name);
  }
  #receipt(kind: string, p: Pending | null, reasonCode: string,
    extra: { approver?: string | null; renderingHash?: string | null;
      gateReceiptHash?: string | null; autoReceiptHash?: string | null;
      agentId?: string | null; callId?: string | null; tier?: RiskTier | null;
      payloadHash?: string | null; pendingId?: string | null } = {}): ApproverReceipt {
    const prevHash = this.#receipts.length
      ? this.#receipts[this.#receipts.length - 1].receiptHash : GENESIS;
    const base = {
      v: 1 as const, seq: ++this.#seq, kind, at: Math.max(0, this.#now()),
      pendingId: extra.pendingId ?? p?.id ?? null,
      agentIdHash: (extra.agentId ?? p?.proposal?.agentId) ? hashJson({ agentId: extra.agentId ?? p?.proposal?.agentId }) : null,
      callIdHash: (extra.callId ?? p?.proposal?.callId) ? hashJson({ callId: extra.callId ?? p?.proposal?.callId }) : null,
      tier: extra.tier ?? p?.tier ?? null, reasonCode,
      payloadHash: extra.payloadHash ?? p?.payloadHash ?? null,
      renderingHash: extra.renderingHash ?? null,
      approver: extra.approver ?? null,
      gateReceiptHash: extra.gateReceiptHash ?? null,
      autoReceiptHash: extra.autoReceiptHash ?? null, prevHash,
    };
    const receiptHash = hashJson(base);
    const sig = signed(this.#checkerKey, APPROVER_DOMAINS.receipt, { ...base, receiptHash });
    const r: ApproverReceipt = { ...base, receiptHash, signatureHex: sig.signatureHex };
    this.#receipts.push(r);
    if (p) p.lastReceiptHash = receiptHash;
    return r;
  }
  /** Rate-limited refusal receipt: beyond 100/hour, coalesce to head. */
  #refusalReceipt(kind: string, reasonCode: string, pendingId: string | null): string {
    const nowMs = Math.max(0, this.#now());
    if (nowMs - this.#refusalReceiptWindow.start >= 3600_000)
      this.#refusalReceiptWindow = { start: nowMs, count: 0 };
    if (++this.#refusalReceiptWindow.count > 100)
      return this.#receipts.length
        ? this.#receipts[this.#receipts.length - 1].receiptHash : GENESIS;
    return this.#receipt(kind, null, reasonCode, { pendingId }).receiptHash;
  }
  receipts(): ApproverReceipt[] {
    return this.#receipts.map((r) => snapshotFreeze(r));
  }
  /** Offline chain check: seq, prevHash, hash, checker signature. */
  verifyReceiptChain(): { ok: boolean; problems: string[] } {
    const problems: string[] = [];
    let prev = GENESIS;
    this.#receipts.forEach((r, i) => {
      if (r.seq !== i + 1) problems.push(`seq gap at ${i}`);
      if (r.prevHash !== prev) problems.push(`prevHash break at seq ${r.seq}`);
      const { receiptHash, signatureHex, ...base } = r;
      if (hashJson(base) !== receiptHash) problems.push(`hash mismatch at seq ${r.seq}`);
      if (!verifyDoc(this.#checkerKey.publicKeyHex, APPROVER_DOMAINS.receipt,
        { ...base, receiptHash }, signatureHex))
        problems.push(`signature invalid at seq ${r.seq}`);
      prev = r.receiptHash;
    });
    return { ok: problems.length === 0, problems };
  }

  #sweep(): void {
    const now = this.#now();
    for (const [nonce, exp] of this.#fetchNonces) if (now >= exp) this.#fetchNonces.delete(nonce);
    for (const p of this.#pending.values()) {
      if (p.state === "PENDING_APPROVAL" && now >= p.expiresAt) {
        p.state = "EXPIRED"; p.reasonCode = "pending_expired";
        this.#receipt("expired", p, "pending_expired");
        p.proposal = null; p.presented = null;
      }
    }
  }
  #renderingFor(p: Pending, approver: string): string {
    const chain = p.presented?.capabilityChain;
    return approvalRenderingFor({
      proposal: p.proposal!, tier: p.tier as 2 | 3, expiresAt: p.expiresAt,
      approver, policy: this.#gate.compiledPolicy,
      effectiveEffects: effectiveEffectsFor(this.#gate.compiledPolicy, p.proposal!.tool)
        ?? [p.proposal!.effect],
      evidence: p.presented?.evidence ?? [],
      capabilityChainHash: chain?.length ? chainHashOf(chain) : null,
      capabilityTierCeiling: chain?.length ? chain[chain.length - 1].doc.tierCeiling : undefined,
    });
  }

  submit(proposalIn: unknown, presentedIn: unknown = {}): SubmitResult {
    this.#sweep();
    const reject = (reasonCode: string, reason: string,
      extra: Parameters<ApproverGateway["#receipt"]>[3] = {}): SubmitResult => {
      // Refusal-receipt rate limit (flood fence): beyond 100/hour the
      // refusal still returns, receipt coalesces to the last head.
      const nowMs = Math.max(0, this.#now());
      if (nowMs - this.#refusalReceiptWindow.start >= 3600_000)
        this.#refusalReceiptWindow = { start: nowMs, count: 0 };
      if (++this.#refusalReceiptWindow.count > 100)
        return { ok: false, state: "REJECTED", reasonCode, reason, pendingId: null,
          tier: extra.tier ?? null, payloadHash: extra.payloadHash ?? null,
          expiresAt: null, approvers: this.#approvers(),
          receiptHash: this.#receipts.length
            ? this.#receipts[this.#receipts.length - 1].receiptHash : GENESIS };
      const r = this.#receipt("submit_refused", null, reasonCode, extra);
      return { ok: false, state: "REJECTED", reasonCode, reason, pendingId: null,
        tier: extra.tier ?? null, payloadHash: extra.payloadHash ?? null,
        expiresAt: null, approvers: this.#approvers(), receiptHash: r.receiptHash };
    };
    let proposal: Proposal;
    let presented: Presented;
    try { proposal = snapshotFreeze(proposalIn) as Proposal; }
    catch (e) { return reject("malformed_proposal", `proposal malformed: ${errorText(e)}`); }
    try { presented = snapshotFreeze(presentedIn ?? {}) as Presented; }
    catch (e) { return reject("presented_malformed", `presented malformed: ${errorText(e)}`); }
    if (!proposal || typeof proposal !== "object" || Array.isArray(proposal)
      || !isCleanString(proposal.agentId) || !isCleanString(proposal.callId)
      || !isCleanString(proposal.tool) || !isCleanString(proposal.action))
      return reject("malformed_proposal", "proposal malformed; unknown halts, never queued");
    if (!presented || typeof presented !== "object" || Array.isArray(presented))
      return reject("presented_malformed", "presented material is not an object");
    if (presented.approvalToken !== undefined || presented.certificate !== undefined)
      return reject("queue_owns_approval",
        "submit must not carry approvalToken/certificate; the approver queue owns that step, presented material is never ignored",
        { agentId: proposal.agentId, callId: proposal.callId });
    let payloadHash: string;
    try { payloadHash = actionHashOf(proposal); }
    catch (e) { return reject("malformed_proposal", `proposal unhashable: ${errorText(e)}`); }
    const ids = { agentId: proposal.agentId, callId: proposal.callId, payloadHash };
    if (this.#deniedPayloads.has(payloadHash))
      return reject("denied_payload_tombstone",
        "this exact payload was denied by a named approver; exact resubmission refused", ids);
    const callKey = `${proposal.agentId}:${proposal.callId}`;
    const existingId = this.#byCall.get(callKey);
    if (existingId) {
      const ex = this.#pending.get(existingId)!;
      if (ex.state === "PENDING_APPROVAL" && ex.payloadHash === payloadHash) {
        const r = this.#receipt("duplicate_refused", ex, "duplicate_pending_idempotent", ids);
        return { ok: true, state: ex.state, reasonCode: "duplicate_pending_idempotent",
          reason: "identical submission already pending; same pendingId returned",
          pendingId: ex.id, tier: ex.tier, payloadHash, expiresAt: ex.expiresAt,
          approvers: this.#approvers(), receiptHash: r.receiptHash };
      }
      return reject("duplicate_call_conflict",
        "callId already used with a different payload or terminal state; resubmission requires a new callId", ids);
    }
    const now = this.#now();
    if (now < 0) return reject("clock_malformed", "gateway clock malformed; fail closed", ids);

    let call: { result: AutoResult; execution?: { ok: boolean; reason: string; output?: unknown } };
    try { call = this.#gateway.call(proposal, presented); }
    catch (e) { return reject("gateway_error", `gateway call failed closed: ${errorText(e)}`, ids); }
    const res = call.result;
    const hashes = { autoReceiptHash: hashJson(res.receipt),
      gateReceiptHash: res.gateResult ? hashJson(res.gateResult.receipt) : null };
    const id = randomBytes(16).toString("hex");

    if (res.verdict === "allow") {
      const executed = call.execution?.ok === true;
      const p: Pending = { id, state: executed ? "EXECUTED" : "EXECUTION_UNKNOWN",
        tier: res.tier, reasonCode: res.reasonCode, proposal: null, presented: null,
        payloadHash, createdAt: now, expiresAt: now, attempts: 0, unauthAttempts: 0,
        output: executed ? call.execution?.output : undefined, lastReceiptHash: "" };
      // Retain identity for duplicate fence without plaintext.
      (p as Pending & { agentId?: string }).agentId = proposal.agentId;
      this.#pending.set(id, p); this.#byCall.set(callKey, id);
      const r = this.#receipt(executed ? "auto_executed" : "execution_unknown", p,
        res.reasonCode, { ...ids, tier: res.tier, ...hashes });
      return { ok: executed, state: p.state, reasonCode: res.reasonCode,
        reason: executed ? "executed inside gateway" : (call.execution?.reason ?? "execution outcome unknown"),
        pendingId: id, tier: res.tier, payloadHash, expiresAt: null,
        approvers: this.#approvers(), output: p.output, receiptHash: r.receiptHash };
    }
    if (res.verdict !== "escalate" || !QUEUEABLE.has(res.reasonCode)
      || (res.tier !== 2 && res.tier !== 3)) {
      const state: PendingState = res.verdict === "halt_unknown" ? "HALTED" : "REFUSED";
      const p: Pending = { id, state, tier: res.tier, reasonCode: res.reasonCode,
        proposal: null, presented: null, payloadHash, createdAt: now, expiresAt: now,
        attempts: 0, unauthAttempts: 0, lastReceiptHash: "" };
      this.#pending.set(id, p); this.#byCall.set(callKey, id);
      const r = this.#receipt("submit_refused", p, res.reasonCode,
        { ...ids, tier: res.tier, ...hashes });
      return { ok: false, state, reasonCode: res.reasonCode, reason: res.reason,
        pendingId: id, tier: res.tier, payloadHash, expiresAt: null,
        approvers: this.#approvers(), receiptHash: r.receiptHash };
    }
    // Evidence pre-check: approver cannot fix missing required evidence.
    const requiredKinds = res.tier === 3
      ? this.#gate.compiledPolicy.doc.evidence.requiredTier3
      : this.#gate.compiledPolicy.doc.evidence.requiredTier2;
    const haveKinds = new Set((presented.evidence ?? []).map((e) => e?.kind));
    if (requiredKinds.some((k) => !haveKinds.has(k))) {
      const p: Pending = { id, state: "REFUSED", tier: res.tier,
        reasonCode: "evidence_required", proposal: null, presented: null,
        payloadHash, createdAt: now, expiresAt: now, attempts: 0, unauthAttempts: 0, lastReceiptHash: "" };
      this.#pending.set(id, p); this.#byCall.set(callKey, id);
      const r = this.#receipt("submit_refused", p, "evidence_required",
        { ...ids, tier: res.tier, ...hashes });
      return { ok: false, state: "REFUSED", reasonCode: "evidence_required",
        reason: `required evidence kinds missing (${requiredKinds.join(",")}); attach evidence and resubmit with a new callId`,
        pendingId: id, tier: res.tier, payloadHash, expiresAt: null,
        approvers: this.#approvers(), receiptHash: r.receiptHash };
    }
    // Queueable escalation: caps, then expiry window.
    const live = [...this.#pending.values()].filter((p) => p.state === "PENDING_APPROVAL");
    if (live.length >= this.#maxGlobal
      || live.filter((p) => p.proposal?.agentId === proposal.agentId).length >= this.#maxPerAgent)
      return reject("queue_full", "pending approval queue full; existing pendings intact", ids);
    const policy = this.#gate.compiledPolicy;
    let expiresAt = Math.min(now + this.#ttl, policy.doc.expiresAt,
      now + policy.doc.approvalMaxAgeMs);
    for (const ev of presented.evidence ?? []) {
      const maxAge = res.tier === 3 ? policy.doc.evidence.tier3MaxAgeMs
        : policy.doc.evidence.tier2MaxAgeMs;
      if (Number.isSafeInteger(ev.issuedAt)) expiresAt = Math.min(expiresAt, ev.issuedAt + maxAge);
      if (Number.isSafeInteger(ev.expiresAt)) expiresAt = Math.min(expiresAt, ev.expiresAt);
    }
    const chain = presented.capabilityChain;
    if (chain?.length && Number.isSafeInteger(chain[chain.length - 1].doc.expiresAt))
      expiresAt = Math.min(expiresAt, chain[chain.length - 1].doc.expiresAt);
    if (presented.presenterProof && Number.isSafeInteger(presented.presenterProof.doc.expiresAt))
      expiresAt = Math.min(expiresAt, presented.presenterProof.doc.expiresAt);
    if (expiresAt - now < 15_000)
      return reject("pending_window_too_short",
        "approval window under 15s (evidence/capability/proof freshness); resubmit with fresh material and a new callId", ids);
    const p: Pending = { id, state: "PENDING_APPROVAL", tier: res.tier,
      reasonCode: res.reasonCode, proposal, presented, payloadHash,
      createdAt: now, expiresAt, attempts: 0, unauthAttempts: 0, lastReceiptHash: "" };
    this.#pending.set(id, p); this.#byCall.set(callKey, id);
    const r = this.#receipt("queued", p, res.reasonCode, { ...ids, tier: res.tier, ...hashes });
    return { ok: true, state: "PENDING_APPROVAL", reasonCode: res.reasonCode,
      reason: res.reason, pendingId: id, tier: res.tier, payloadHash, expiresAt,
      approvers: this.#approvers(), receiptHash: r.receiptHash };
  }

  #verifyDecision(authIn: unknown, decision: "deny" | "fetch"):
    { doc: ApproverDecisionDoc } | { problem: string } {
    try {
      const auth = snapshotFreeze(authIn) as Signed<ApproverDecisionDoc>;
      const env = signedEnvelopeProblem(auth, APPROVER_DOMAINS.decision, "approver decision");
      if (env) return { problem: env };
      const strict = strictKeys(auth.doc, DECISION_KEYS, "approver decision doc");
      if (strict) return { problem: strict };
      const doc = auth.doc;
      if (doc.v !== 1 || doc.decision !== decision) return { problem: "decision kind mismatch" };
      if (!isCleanString(doc.approver) || !isCleanString(doc.nonce)
        || !Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt))
        return { problem: "decision doc malformed" };
      if (doc.policyHash !== this.#gate.policyHash) return { problem: "decision policyHash mismatch" };
      const approver = this.#gate.compiledPolicy.approversByName.get(doc.approver);
      if (!approver || approver.revoked
        || this.#gate.runtimeRevocations().revokedApprovers.includes(doc.approver))
        return { problem: "approver is not a named non-revoked approver" };
      if (auth.signer !== doc.approver || auth.publicKeyHex !== approver.publicKeyHex
        || !verifyDoc(approver.publicKeyHex, APPROVER_DOMAINS.decision, doc, auth.signatureHex))
        return { problem: "decision signature does not verify for the named approver" };
      const now = this.#now();
      if (now < doc.issuedAt || now >= doc.expiresAt || doc.expiresAt - doc.issuedAt > 300_000)
        return { problem: "decision doc expired, future-dated, or window too wide" };
      return { doc };
    } catch (e) { return { problem: `decision malformed: ${errorText(e)}` }; }
  }

  listPending(fetchAuth: unknown): PendingSummary[] | { ok: false; reasonCode: string; reason: string } {
    this.#sweep();
    const v = this.#verifyDecision(fetchAuth, "fetch");
    if ("problem" in v) return { ok: false, reasonCode: "fetch_auth_refused", reason: v.problem };
    if (v.doc.pendingId !== null)
      return { ok: false, reasonCode: "fetch_auth_refused", reason: "list fetch-auth must not name a pendingId" };
    if (this.#fetchNonces.has(v.doc.nonce))
      return { ok: false, reasonCode: "fetch_auth_replay", reason: "fetch-auth nonce already used" };
    this.#fetchNonces.set(v.doc.nonce, v.doc.expiresAt);
    return [...this.#pending.values()]
      .filter((p) => p.state === "PENDING_APPROVAL")
      .map((p) => ({ pendingId: p.id, tier: p.tier, reasonCode: p.reasonCode,
        payloadHash: p.payloadHash, policyHash: this.#gate.policyHash,
        createdAt: p.createdAt, expiresAt: p.expiresAt, approvers: this.#approvers() }));
  }

  showPending(pendingId: string, fetchAuth: unknown):
    PendingDetail | { ok: false; reasonCode: string; reason: string } {
    this.#sweep();
    const v = this.#verifyDecision(fetchAuth, "fetch");
    if ("problem" in v) return { ok: false, reasonCode: "fetch_auth_refused", reason: v.problem };
    if (v.doc.pendingId !== pendingId)
      return { ok: false, reasonCode: "fetch_auth_refused", reason: "show fetch-auth must bind this pendingId" };
    if (this.#fetchNonces.has(v.doc.nonce))
      return { ok: false, reasonCode: "fetch_auth_replay", reason: "fetch-auth nonce already used" };
    this.#fetchNonces.set(v.doc.nonce, v.doc.expiresAt);
    const p = this.#pending.get(pendingId);
    if (!p || p.state !== "PENDING_APPROVAL" || !p.proposal)
      return { ok: false, reasonCode: "pending_not_found",
        reason: p ? `pending is ${p.state}` : "unknown pendingId" };
    const rendering = this.#renderingFor(p, v.doc.approver);
    const serverNow = this.#now();
    const prop = p.proposal;
    const chain = p.presented?.capabilityChain;
    const challenge: ApprovalTokenDoc = {
      v: 4, approver: v.doc.approver, agentId: prop.agentId, callId: prop.callId,
      actionHash: p.payloadHash, policyHash: this.#gate.policyHash,
      action: prop.action, tool: prop.tool, effect: prop.effect,
      effectiveEffects: effectiveEffectsFor(this.#gate.compiledPolicy, prop.tool) ?? [prop.effect],
      recipient: prop.recipient ?? null, amount: prop.amount ?? null, mint: prop.mint ?? null,
      capabilityChainHash: chain?.length ? chainHashOf(chain) : null,
      evidenceHash: evidenceHashOf(p.presented?.evidence ?? []),
      modelOutputHash: prop.modelReceipt?.outputHash ?? null,
      rendering, renderingHash: hashJson({ rendering }),
      nonce: `gw:${p.id}`, issuedAt: serverNow, expiresAt: p.expiresAt,
      tier: p.tier as 2 | 3,
    };
    return { pendingId: p.id, tier: p.tier, reasonCode: p.reasonCode,
      payloadHash: p.payloadHash, policyHash: this.#gate.policyHash,
      createdAt: p.createdAt, expiresAt: p.expiresAt, approvers: this.#approvers(),
      rendering, renderingHash: challenge.renderingHash,
      approvalNonce: `gw:${p.id}`, serverNow, challenge };
  }

  #attempt(p: Pending, kind: string, reasonCode: string, reason: string,
    approver: string | null = null, authenticated = false): DecisionResult {
    // Unauthenticated garbage never expires a pending (griefing fence);
    // only signed-approver mismatches count toward attempts_exhausted.
    // Unauthenticated attempt receipts coalesce after the cap.
    if (!authenticated) {
      p.unauthAttempts++;
      if (p.unauthAttempts > this.#maxAttempts)
        return { ok: false, state: p.state, reasonCode, reason, pendingId: p.id,
          receiptHash: p.lastReceiptHash };
      const r0 = this.#receipt(kind, p, reasonCode, { approver });
      return { ok: false, state: p.state, reasonCode, reason, pendingId: p.id,
        receiptHash: r0.receiptHash };
    }
    p.attempts++;
    const r = this.#receipt(kind, p, reasonCode, { approver });
    if (p.attempts >= this.#maxAttempts && p.state === "PENDING_APPROVAL") {
      p.state = "EXPIRED"; p.reasonCode = "attempts_exhausted";
      this.#receipt("expired", p, "attempts_exhausted", { approver });
      p.proposal = null; p.presented = null;
      return { ok: false, state: "EXPIRED", reasonCode: "attempts_exhausted",
        reason: "decision attempt limit reached; pending expired", pendingId: p.id,
        receiptHash: r.receiptHash };
    }
    return { ok: false, state: p.state, reasonCode, reason, pendingId: p.id,
      receiptHash: r.receiptHash };
  }

  approve(pendingId: string, approvalTokenIn: unknown): DecisionResult {
    this.#sweep();
    const p = this.#pending.get(pendingId);
    if (!p) {
      return { ok: false, state: "REJECTED", reasonCode: "pending_not_found",
        reason: "unknown pendingId", pendingId,
        receiptHash: this.#refusalReceipt("approve_attempt_refused", "pending_not_found", pendingId) };
    }
    if (p.state !== "PENDING_APPROVAL" || !p.proposal || !p.presented) {
      const r = this.#receipt("approve_attempt_refused", p, "pending_terminal");
      return { ok: false, state: p.state, reasonCode: "pending_terminal",
        reason: `pending already ${p.state}; exactly one terminal transition`,
        pendingId, receiptHash: r.receiptHash };
    }
    let token: Signed<ApprovalTokenDoc>;
    try { token = snapshotFreeze(approvalTokenIn) as Signed<ApprovalTokenDoc>; }
    catch (e) { return this.#attempt(p, "approve_attempt_refused", "approval_malformed", errorText(e)); }
    const doc = token?.doc;
    const approverRec = isCleanString(doc?.approver)
      ? this.#gate.compiledPolicy.approversByName.get(doc.approver) : undefined;
    const authenticated = !!approverRec && token.signer === doc.approver
      && token.publicKeyHex === approverRec.publicKeyHex
      && verifyDoc(approverRec.publicKeyHex, "neuron-authority/approval/v3", doc, token.signatureHex);
    const bad = (reason: string) =>
      this.#attempt(p, "approve_attempt_refused", "approval_challenge_mismatch", reason,
        isCleanString(doc?.approver) ? doc.approver : null, authenticated);
    if (!doc || typeof doc !== "object") return bad("approval token malformed");
    if (doc.nonce !== `gw:${p.id}`) return bad("approval nonce does not match gateway challenge");
    if (doc.expiresAt !== p.expiresAt) return bad("approval expiry does not match gateway challenge");
    if (doc.actionHash !== p.payloadHash) return bad("approval actionHash does not match pending payload");
    if (doc.policyHash !== this.#gate.policyHash) return bad("approval policyHash mismatch");
    if (doc.tier !== p.tier) return bad("approval tier mismatch");
    if (!Number.isSafeInteger(doc.issuedAt) || doc.issuedAt < p.createdAt
      || doc.issuedAt > this.#now() || doc.issuedAt >= p.expiresAt)
      return bad("approval issuedAt outside pending window");
    if (!this.#approvers().includes(doc.approver))
      return bad("approver is not a named non-revoked approver");
    const rendering = this.#renderingFor(p, doc.approver);
    if (doc.rendering !== rendering || doc.renderingHash !== hashJson({ rendering }))
      return bad("approval rendering does not match rendering shown for this approver");
    const prop = p.proposal;
    const chain = p.presented.capabilityChain;
    if (doc.agentId !== prop.agentId || doc.callId !== prop.callId
      || doc.action !== prop.action || doc.tool !== prop.tool || doc.effect !== prop.effect
      || doc.recipient !== (prop.recipient ?? null) || doc.amount !== (prop.amount ?? null)
      || doc.mint !== (prop.mint ?? null)
      || doc.capabilityChainHash !== (chain?.length ? chainHashOf(chain) : null)
      || doc.evidenceHash !== evidenceHashOf(p.presented.evidence ?? [])
      || doc.modelOutputHash !== (prop.modelReceipt?.outputHash ?? null)
      || JSON.stringify(doc.effectiveEffects) !== JSON.stringify(
        effectiveEffectsFor(this.#gate.compiledPolicy, prop.tool) ?? [prop.effect]))
      return bad("approval doc fields do not match pending proposal exactly");
    // Synchronous finalize: no await between check and terminal set.
    let certificate;
    try {
      certificate = buildCertificate({ proposal: p.proposal, policy: this.#gate.compiledPolicy,
        capabilityChain: p.presented.capabilityChain, evidence: p.presented.evidence ?? [],
        allowanceHash: this.#gate.allowanceHashFor(p.proposal.action),
        tier: p.tier as 2 | 3, nonce: `gw-cert:${p.id}`, expiresAt: p.expiresAt });
    } catch (e) {
      p.state = "FINALIZE_REFUSED"; p.reasonCode = "certificate_mint_failed";
      const r = this.#receipt("approved_finalize_refused", p, p.reasonCode, { approver: doc.approver });
      p.proposal = null; p.presented = null;
      return { ok: false, state: p.state, reasonCode: p.reasonCode,
        reason: `certificate mint failed closed: ${errorText(e)}`, pendingId, receiptHash: r.receiptHash };
    }
    p.state = "FINALIZING"; // reentrancy fence: executor callback cannot re-decide
    let call;
    try {
      call = this.#gateway.call(p.proposal, { ...p.presented, certificate, approvalToken: token });
    } catch (e) {
      p.state = "FINALIZE_REFUSED"; p.reasonCode = "gateway_error";
      const r = this.#receipt("approved_finalize_refused", p, p.reasonCode, { approver: doc.approver });
      p.proposal = null; p.presented = null;
      return { ok: false, state: p.state, reasonCode: p.reasonCode,
        reason: `finalize failed closed: ${errorText(e)}`, pendingId, receiptHash: r.receiptHash };
    }
    const res = call.result;
    const hashes = { autoReceiptHash: hashJson(res.receipt),
      gateReceiptHash: res.gateResult ? hashJson(res.gateResult.receipt) : null,
      approver: doc.approver, renderingHash: doc.renderingHash };
    if (res.verdict === "allow" && call.execution?.ok) {
      p.state = "EXECUTED"; p.reasonCode = res.reasonCode; p.output = call.execution.output;
      const r = this.#receipt("executed", p, res.reasonCode, hashes);
      p.proposal = null; p.presented = null;
      return { ok: true, state: p.state, reasonCode: res.reasonCode,
        reason: "approved by named approver; executed exact snapshot inside gateway",
        pendingId, output: p.output, receiptHash: r.receiptHash };
    }
    if (res.verdict === "allow") {
      p.state = "EXECUTION_UNKNOWN"; p.reasonCode = res.reasonCode;
      const r = this.#receipt("execution_unknown", p, res.reasonCode, hashes);
      p.proposal = null; p.presented = null;
      return { ok: false, state: p.state, reasonCode: res.reasonCode,
        reason: call.execution?.reason ?? "execution outcome unknown; token burned, no retry",
        pendingId, receiptHash: r.receiptHash };
    }
    p.state = "FINALIZE_REFUSED"; p.reasonCode = res.reasonCode;
    const r = this.#receipt("approved_finalize_refused", p, res.reasonCode, hashes);
    p.proposal = null; p.presented = null;
    return { ok: false, state: p.state, reasonCode: res.reasonCode, reason: res.reason,
      pendingId, receiptHash: r.receiptHash };
  }

  deny(pendingId: string, denyDocIn: unknown): DecisionResult {
    this.#sweep();
    const p = this.#pending.get(pendingId);
    if (!p) {
      return { ok: false, state: "REJECTED", reasonCode: "pending_not_found",
        reason: "unknown pendingId", pendingId,
        receiptHash: this.#refusalReceipt("deny_attempt_refused", "pending_not_found", pendingId) };
    }
    if (p.state !== "PENDING_APPROVAL" || !p.proposal) {
      const r = this.#receipt("deny_attempt_refused", p, "pending_terminal");
      return { ok: false, state: p.state, reasonCode: "pending_terminal",
        reason: `pending already ${p.state}; exactly one terminal transition`,
        pendingId, receiptHash: r.receiptHash };
    }
    const v = this.#verifyDecision(denyDocIn, "deny");
    if ("problem" in v)
      return this.#attempt(p, "deny_attempt_refused", "deny_refused", v.problem);
    const doc = v.doc;
    const renderingHash = hashJson({ rendering: this.#renderingFor(p, doc.approver) });
    if (doc.pendingId !== p.id || doc.payloadHash !== p.payloadHash
      || doc.renderingHash !== renderingHash || doc.nonce !== `gw:${p.id}`)
      return this.#attempt(p, "deny_attempt_refused", "deny_challenge_mismatch",
        "deny doc does not bind this pending/payload/rendering/challenge", doc.approver, true);
    p.state = "DENIED"; p.reasonCode = "denied_by_approver";
    this.#deniedPayloads.add(p.payloadHash);
    const r = this.#receipt("denied", p, p.reasonCode,
      { approver: doc.approver, renderingHash });
    p.proposal = null; p.presented = null;
    return { ok: true, state: "DENIED", reasonCode: p.reasonCode,
      reason: "denied by named approver; payload tombstoned", pendingId,
      receiptHash: r.receiptHash };
  }

  status(pendingId: string): StatusResult {
    this.#sweep();
    const p = this.#pending.get(pendingId);
    if (!p) return { ok: false, state: "UNKNOWN", reasonCode: "pending_not_found",
      pendingId, tier: null, payloadHash: null, expiresAt: null, receiptHash: null };
    return { ok: p.state === "EXECUTED" || p.state === "PENDING_APPROVAL",
      state: p.state, reasonCode: p.reasonCode, pendingId, tier: p.tier,
      payloadHash: p.payloadHash,
      expiresAt: p.state === "PENDING_APPROVAL" ? p.expiresAt : null,
      output: p.state === "EXECUTED" ? p.output : undefined,
      receiptHash: p.lastReceiptHash || null };
  }
}
export { isHex64 };
