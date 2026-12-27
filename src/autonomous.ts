import { randomBytes, randomUUID } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync,
  statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  deepFreeze, errorText, hashJson, isCleanString, isHex64, isHex128, parseAmount, parseStrictJson, snapshotFreeze, strictKeys, plainArrayValues, PLAIN_ARRAY_INTAKE_MAX } from "./canonical.ts";
import {
  DOMAINS, cloneKeyPair, keyMaterialProblem, signDoc, signed, signedEnvelopeProblem, verifyDoc,
  type KeyPair, type Signed,
} from "./keys.ts";
import {
  compilePolicyUpdate, diffPolicy, matchForbid,
  type CompiledPolicy, type EffectClass, type PolicyDoc, type RiskTier,
  type WideningAckDoc,
} from "./policy.ts";
import { checkEvidence, evidenceHashOf } from "./evidence.ts";
import {
  capabilityCovers, chainHashOf, verifyCapabilityChain, type CapabilityDoc,
} from "./capability.ts";
import { applicability, callCapFor, deriveTier, preliminaryTier, windowCount, windowSum } from "./decision.ts";
import {
  actionHashOf, type ApprovalGate, type GateResult, type Presented, type Proposal,
} from "./gate.ts";
import { fsyncParentDir, writeTmpFileFsync, type SpendEvent } from "./store.ts";

/** Autonomous mode (Round 3 final hardened, synthetic yard only).
 *
 * Model: a human issuer signs ONE autonomous policy envelope (policy hash +
 * risk budget + auto-tier ceiling + expiry + agent). Inside that signed
 * budget, actions at or below the ceiling execute with zero per-action
 * human (exact exceptions: Tier 3 named-human, halt reset, expiry
 * renewal, widening ack, revocation/pause, clock recovery, capability/
 * evidence issuance). Tier 3 (irreversible-on-person) has NO auto path:
 * the ceiling compiler rejects >= 3 and the classifier routes Tier 3 to a
 * named human before any budget logic. Unknown tool/effect halts.
 *
 * Layering: this sits ON TOP of ApprovalGate. Every gateway call still
 * runs gate.evaluate (registry effects, forbids, caps, capability chain,
 * presenter proof, evidence). The single place autonomous mode changes a
 * gate outcome: a Tier 2 gate *escalation* whose only missing ingredient
 * is the per-action human token/certificate (reasonCode approval_required
 * or certificate_required, with neither presented) may be auto-allowed
 * when the signed envelope ceiling is 2, the capability chain covers the
 * action with leaf tierCeiling >= 2, combined period/global/call caps
 * (gate spend + engine-recorded Tier 2 auto spend) still hold, and the
 * risk budget covers the debit. Round 3 allowance fence: the override
 * never fires when the Tier 2 escalation is caused by allowance/
 * ask-first state — amount above the signed askFirstAbove without the
 * envelope's explicit signed askFirstAutoGranted grant, a rule
 * autoTierCeiling of 0, capability not covering, exhausted
 * period/global/call allowance, or missing evidence. Gate
 * refusals/halts are never overridden.
 * A presented-but-invalid token/certificate is never ignored: if either
 * is presented, the gate verdict stands exactly (human path).
 *
 * Honest fences: in-process reference only. Complete mediation in a real
 * host needs process/host isolation so the agent cannot reach the
 * executor except through this gateway; nothing here proves that. No
 * Neuron integration, no live chain, no money, no person claim. */

export const AUTO_DOMAINS = {
  envelope: "neuron-authority/autonomous-envelope/v1",
  revocation: "neuron-authority/autonomous-revocation/v1",
  haltReset: "neuron-authority/autonomous-halt-reset/v1",
  delegation: "neuron-authority/autonomous-delegation/v1",
  anchor: "neuron-authority/autonomous-anchor/v1",
  executionToken: "neuron-authority/autonomous-execution-token/v1",
  receipt: "neuron-authority/autonomous-receipt/v1",
  wideningAck: "neuron-authority/autonomous-widening-ack/v1",
  storeState: "neuron-authority/autonomous-store-state/v1",
  clockRecovery: "neuron-authority/autonomous-clock-recovery/v1",
} as const;

/** Signed halt-reset rate limit: at most this many resets per rolling
 * logical hour. Repeated halts are an investigation signal, not a
 * reset-button loop; the named-human path stays available throughout. */
export const MAX_HALT_RESETS_PER_HOUR = 3;

/** Reverse-audit pass 2 retention horizon: window arrays (velocity /
 * refusal / churn) and engine spend events are retained at least this
 * long even when the signed window is shorter, and signed anomaly /
 * policy period windows are capped at this horizon at compile. A
 * successor that NARROWS a fence by lengthening its window therefore
 * still sees the retained history it must count (previously pruning
 * under the old short window silently defeated the narrowing). */
export const WINDOW_RETENTION_MS = 7 * 86_400_000;

export class AutonomousError extends Error {}
const bad = (m: string): never => { throw new AutonomousError(m); };

/* ---------------- Signed autonomous envelope ---------------- */

export interface BudgetParams {
  /** Total risk capacity, milli-points (1000 = 1 point). Integer math only. */
  capacityMilli: number;
  /** Linear refill, milli-points per second of monotonic logical time. */
  refillMilliPerSecond: number;
  /** One auto action may never debit more than this; larger escalates. */
  perActionDebitCapMilli: number;
  /** Base-units amount that costs 1000 milli-points (1 point), ceil-divided. */
  amountUnitBaseUnits: string;
  baseDebitMilli: { tier0: number; tier1: number; tier2: number };
  /** Extra debit when the recipient is novel for this agent. */
  noveltyDebitMilli: number;
}
export interface AnomalyParams {
  velocityWindowMs: number; velocityMaxAutoActions: number;
  refusalWindowMs: number; refusalMax: number;
  churnWindowMs: number; churnMaxNewRecipients: number;
  /** Amount spike: amount > spikeFactor * rolling median (per agent+action,
   * needs >= 3 baseline samples) and amount >= spikeMinAmount => halt. */
  spikeFactor: number; spikeMinAmount: string;
}
export interface AutonomousEnvelopeDoc {
  v: 1; issuer: string; agentId: string; policyHash: string;
  epoch: number; issuedAt: number; expiresAt: number;
  /** Max tier auto-allowed. 0|1|2 only; >= 3 rejected at compile
   * (Article Zero: Tier 3 irreversible-on-person is named-human only). */
  autoTierCeiling: 0 | 1 | 2;
  actions: string[];
  budget: BudgetParams; anomaly: AnomalyParams;
  maxClockSkewMs: number; executionTokenTtlMs: number;
  maxDelegationDepth: number;
  /** Round 3 explicit signed grant: Tier 2 auto may replace the
   * per-action human for amounts ABOVE the policy rule askFirstAbove.
   * Absent/false = ask-first state blocks the Tier 2 override
   * (fail closed); the envelope ceiling alone is not that grant.
   * Delegated children do NOT inherit it (attenuation). */
  askFirstAutoGranted?: boolean;
  /** Reverse-audit pass 1 bound on the boolean grant: when present, Tier 2
   * auto above askFirstAbove is additionally capped at this amount
   * (base-units string). Absent = boolean grant bounded only by budget
   * debit/per-action cap + capability max + policy caps/forbids (the
   * issuer signed that exposure). Children never inherit grant or bound. */
  askFirstAutoMaxAmount?: string;
}
export interface CompiledEnvelope {
  doc: AutonomousEnvelopeDoc; envelopeHash: string;
  warnings: readonly string[];
  /** Set for delegated child envelopes (synthesized, not issuer-signed). */
  parentEnvelopeHash?: string; delegationDepthRemaining: number;
  /** Round 2 cascade: every ancestor envelope hash / agent id above a
   * delegated child. Revoking any ancestor envelope blocks auto mode for
   * the whole subtree; revoking any ancestor agent blocks every path. */
  ancestorEnvelopeHashes?: readonly string[];
  ancestorAgentIds?: readonly string[];
}
const ENVELOPE_KEYS = ["v","issuer","agentId","policyHash","epoch","issuedAt","expiresAt",
  "autoTierCeiling","actions","budget","anomaly","maxClockSkewMs","executionTokenTtlMs",
  "maxDelegationDepth","askFirstAutoGranted","askFirstAutoMaxAmount"];
const BUDGET_KEYS = ["capacityMilli","refillMilliPerSecond","perActionDebitCapMilli",
  "amountUnitBaseUnits","baseDebitMilli","noveltyDebitMilli"];
const ANOMALY_KEYS = ["velocityWindowMs","velocityMaxAutoActions","refusalWindowMs","refusalMax",
  "churnWindowMs","churnMaxNewRecipients","spikeFactor","spikeMinAmount"];

export function signAutonomousEnvelope(key: KeyPair, doc: AutonomousEnvelopeDoc): Signed<AutonomousEnvelopeDoc> {
  return signed(key, AUTO_DOMAINS.envelope, snapshotFreeze(doc));
}

function checkBudget(b: BudgetParams): void {
  const p = strictKeys(b, BUDGET_KEYS, "budget"); if (p) bad(p);
  for (const f of ["capacityMilli","refillMilliPerSecond","perActionDebitCapMilli","noveltyDebitMilli"] as const)
    if (!Number.isSafeInteger(b[f]) || b[f] < 0) bad(`budget.${f} must be a non-negative safe integer (milli-points)`);
  if (b.capacityMilli <= 0) bad("budget.capacityMilli must be positive");
  if (b.perActionDebitCapMilli <= 0 || b.perActionDebitCapMilli > b.capacityMilli)
    bad("budget.perActionDebitCapMilli must be in (0, capacityMilli]");
  const unit = parseAmount(b.amountUnitBaseUnits);
  if (unit === null || unit === 0n) bad("budget.amountUnitBaseUnits must be a positive base-units string");
  const bd = b.baseDebitMilli;
  const bp = strictKeys(bd, ["tier0","tier1","tier2"], "budget.baseDebitMilli"); if (bp) bad(bp);
  for (const f of ["tier0","tier1","tier2"] as const)
    if (!Number.isSafeInteger(bd[f]) || bd[f] <= 0)
      bad(`budget.baseDebitMilli.${f} must be a positive safe integer (every auto action debits; velocity is never free)`);
  if (!(bd.tier0 <= bd.tier1 && bd.tier1 <= bd.tier2))
    bad("budget.baseDebitMilli must be non-decreasing by tier");
}
function checkAnomaly(a: AnomalyParams): void {
  const p = strictKeys(a, ANOMALY_KEYS, "anomaly"); if (p) bad(p);
  for (const f of ["velocityWindowMs","velocityMaxAutoActions","refusalWindowMs","refusalMax",
    "churnWindowMs","churnMaxNewRecipients"] as const)
    if (!Number.isSafeInteger(a[f]) || a[f] <= 0) bad(`anomaly.${f} must be a positive safe integer`);
  for (const f of ["velocityWindowMs","refusalWindowMs","churnWindowMs"] as const)
    if (a[f] > WINDOW_RETENTION_MS)
      bad(`anomaly.${f} exceeds the ${WINDOW_RETENTION_MS}ms retention horizon (window history is retained that long so successor narrowing stays effective)`);
  if (!Number.isSafeInteger(a.spikeFactor) || a.spikeFactor < 2)
    bad("anomaly.spikeFactor must be an integer >= 2");
  if (parseAmount(a.spikeMinAmount) === null) bad("anomaly.spikeMinAmount must be a base-units string");
}

/** Compile + verify an issuer-signed autonomous envelope against a compiled
 * policy. Tampered, wrong-policy, wrong-issuer, or ceiling >= 3 envelopes
 * are refused here; expiry is enforced at decision time (monotonic clock). */
export function compileAutonomousEnvelope(
  signedEnvelope: Signed<AutonomousEnvelopeDoc>, policy: CompiledPolicy,
): CompiledEnvelope {
  let env: Signed<AutonomousEnvelopeDoc>;
  try { env = snapshotFreeze(signedEnvelope); }
  catch (e) { bad(`autonomous envelope malformed: ${errorText(e)}`); }
  const problem = signedEnvelopeProblem(env!, AUTO_DOMAINS.envelope, "autonomous envelope");
  if (problem) bad(problem);
  const doc = env!.doc;
  const strict = strictKeys(doc, ENVELOPE_KEYS, "autonomous envelope doc");
  if (strict) bad(strict);
  if (doc.v !== 1) bad("autonomous envelope version must be 1");
  if (doc.issuer !== policy.doc.issuer) bad("autonomous envelope issuer does not match policy issuer");
  if (env!.signer !== doc.issuer) bad("autonomous envelope signer label does not match issuer");
  if (env!.publicKeyHex !== policy.issuerPublicKeyHex ||
      !verifyDoc(policy.issuerPublicKeyHex, AUTO_DOMAINS.envelope, doc, env!.signatureHex))
    bad("autonomous envelope signature does not verify for the policy issuer (tampered or wrong signer)");
  if (doc.policyHash !== policy.policyHash)
    bad("autonomous envelope is bound to a different policy hash (wrong-policy envelope refused)");
  const agent = policy.agentsById.get(doc.agentId);
  if (!agent || agent.revoked) bad("autonomous envelope agentId is not a registered non-revoked agent");
  if (!Number.isSafeInteger(doc.epoch) || doc.epoch < 1) bad("autonomous envelope epoch must be a positive integer");
  if (!Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
      !(doc.expiresAt > doc.issuedAt)) bad("autonomous envelope expiry must be after issue time");
  if (doc.issuedAt < policy.doc.issuedAt) bad("autonomous envelope issued before the policy it binds");
  if (doc.expiresAt > policy.doc.expiresAt) bad("autonomous envelope outlives the policy it binds");
  if (doc.autoTierCeiling !== 0 && doc.autoTierCeiling !== 1 && doc.autoTierCeiling !== 2)
    bad(`autoTierCeiling ${String(doc.autoTierCeiling)} rejected: autonomous mode may auto-allow at most Tier 2; ` +
      "Tier 3 irreversible-on-person always requires a named human (Article Zero)");
  if (!Array.isArray(doc.actions) || doc.actions.length === 0) bad("autonomous envelope actions must be non-empty");
  if (new Set(doc.actions).size !== doc.actions.length) bad("autonomous envelope actions contain duplicates");
  const warnings: string[] = [];
  for (const action of doc.actions) {
    const rule = policy.rulesByAction.get(action);
    if (!rule) bad(`autonomous envelope action ${action} has no policy rule`);
    if (rule!.effects.includes("irreversible_person"))
      warnings.push(`action ${action} includes irreversible_person: it can never auto-allow; every call escalates to a named human`);
    // Reverse-audit pass 2 availability fence: the classifier unions
    // rule effects into every tool for the action. A legitimately
    // broader rule over-tiers narrower tools (fail closed, human path
    // unaffected) — say so at compile, not at first escalation.
    for (const tool of policy.doc.toolRegistry.filter((t) => t.action === action)) {
      const narrower = rule!.effects.filter((e) => !tool.effects.includes(e));
      if (narrower.length)
        warnings.push(`action ${action} tool ${tool.tool}: rule effects broader than tool registry (${narrower.join("+")} only in rule); autonomous classification follows the registry+rule union, so this tool auto-classifies at the rule tier and may escalate where the gate alone would allow (fail closed; named-human path unaffected)`);
    }
  }
  checkBudget(doc.budget);
  checkAnomaly(doc.anomaly);
  if (!Number.isSafeInteger(doc.maxClockSkewMs) || doc.maxClockSkewMs < 0)
    bad("maxClockSkewMs must be a non-negative safe integer");
  if (!Number.isSafeInteger(doc.executionTokenTtlMs) || doc.executionTokenTtlMs <= 0 ||
      doc.executionTokenTtlMs > 3_600_000) bad("executionTokenTtlMs must be in (0, 1h]");
  if (!Number.isSafeInteger(doc.maxDelegationDepth) || doc.maxDelegationDepth < 0 ||
      doc.maxDelegationDepth > policy.doc.maxDelegationDepth)
    bad("maxDelegationDepth must be within the policy maximum");
  if (doc.askFirstAutoGranted !== undefined && typeof doc.askFirstAutoGranted !== "boolean")
    bad("askFirstAutoGranted must be boolean when present");
  if (doc.askFirstAutoMaxAmount !== undefined &&
      (parseAmount(doc.askFirstAutoMaxAmount) === null ||
       parseAmount(doc.askFirstAutoMaxAmount) === 0n))
    bad("askFirstAutoMaxAmount must be a positive base-units string when present");
  return Object.freeze({ doc, envelopeHash: hashJson(doc),
    warnings: Object.freeze(warnings), delegationDepthRemaining: doc.maxDelegationDepth });
}

/* ---------------- Deterministic auto tier classifier ---------------- */

export interface Classification {
  /** 0|1|2|3, or 4 = unknown/halt. */
  tier: RiskTier; unknown: boolean; reason: string; effects: EffectClass[];
}
/** Pure deterministic classifier: registry+rule effects union (never caller-asserted; a narrower-than-rule registry cannot downgrade)
 * + amount vs the rule ask-first bound + recipient novelty + reversibility.
 * Unknown tool/effect/action mismatch => tier 4 halt, never auto.
 * irreversible_person => Tier 3 always. external_send / data_release /
 * permission_change => Tier 2. money / write_reversible above ask-first
 * => Tier 2, at/below => Tier 1; a novel recipient above half the
 * ask-first bound also routes Tier 2, and novelty always adds debit.
 * read => Tier 0. The gate's deriveTier can only raise this. */
export function classifyAutoTier(policy: CompiledPolicy, proposal: Proposal,
  opts: { recipientNovel?: boolean } = {}): Classification {
  // Verdict helper: malformed/hostile proposal halts at tier 4, never
  // throws and never auto (v0.7.5 reverse audit).
  try { return classifyAutoTierInner(policy, proposal, opts); }
  catch { return { tier: 4, unknown: true, effects: [],
    reason: "proposal malformed; unknown halts, never auto" }; }
}
function classifyAutoTierInner(policy: CompiledPolicy, proposal: Proposal,
  opts: { recipientNovel?: boolean }): Classification {
  if (!proposal || typeof proposal !== "object" || typeof proposal.tool !== "string" ||
      typeof proposal.action !== "string")
    return { tier: 4, unknown: true, effects: [],
      reason: "proposal malformed; unknown halts, never auto" };
  const reg = policy.toolsByName.get(proposal.tool);
  if (!reg) return { tier: 4, unknown: true, effects: [],
    reason: `tool "${proposal.tool}" is not in the signed registry; unknown halts, never auto` };
  // Reverse-audit pass 1: effects are the UNION of registry and rule
  // effects. A tool registered narrower than its rule (policy compile
  // only warns: registry honesty) must not downgrade classification —
  // a send_message rule declaring irreversible_person with a messenger
  // tool declaring only external_send is Tier 3 here, never Tier 2 auto.
  const ruleForUnion = policy.rulesByAction.get(proposal.action);
  const effects = [...new Set([...reg.effects, ...(ruleForUnion?.effects ?? [])])];
  if (reg.action !== proposal.action)
    return { tier: 4, unknown: true, effects,
      reason: `tool ${proposal.tool} is registered for action ${reg.action}, not ${proposal.action}; unknown halts` };
  if (!effects.includes(proposal.effect) || proposal.effect === "unknown")
    return { tier: 4, unknown: true, effects,
      reason: `claimed effect ${String(proposal.effect)} is not a registered effect of tool ${proposal.tool}; unknown halts` };
  if (effects.includes("irreversible_person") || proposal.irreversibleOnPerson === true ||
      reg.irreversibleOnPerson)
    return { tier: 3, unknown: false, effects,
      reason: "irreversible-on-person: Tier 3, named human only, no auto path" };
  if (effects.some((e) => ["external_send","data_release","permission_change"].includes(e)))
    return { tier: 2, unknown: false, effects, reason: "external/data/permission effect: Tier 2" };
  if (effects.length === 1 && effects[0] === "read")
    return { tier: 0, unknown: false, effects, reason: "read: Tier 0" };
  const rule = policy.rulesByAction.get(proposal.action);
  const amount = proposal.amount === undefined ? undefined : parseAmount(proposal.amount);
  if (effects.includes("money") && amount === undefined)
    return { tier: 4, unknown: true, effects, reason: "money action without a parseable amount; unknown halts" };
  if (amount !== undefined && rule?.askFirstAbove !== undefined &&
      amount > parseAmount(rule.askFirstAbove)!)
    return { tier: 2, unknown: false, effects, reason: "amount above signed ask-first bound: Tier 2" };
  if (opts.recipientNovel && amount !== undefined && rule?.askFirstAbove !== undefined &&
      amount * 2n > parseAmount(rule.askFirstAbove)!)
    return { tier: 2, unknown: false, effects,
      reason: "novel recipient above half the signed ask-first bound: Tier 2" };
  return { tier: 1, unknown: false, effects,
    reason: effects.includes("write_reversible")
      ? "reversible write at/below ask-first bound: Tier 1"
      : "bounded money at/below ask-first bound: Tier 1" };
}

/** Risk debit for an auto action, milli-points, integer math.
 * base(tier) + ceil(amount / amountUnit) points + novelty. */
export function debitMilliFor(budget: BudgetParams, tier: 0 | 1 | 2,
  amount: bigint | undefined, recipientNovel: boolean): number {
  try { return debitMilliForInner(budget, tier, amount, recipientNovel); }
  catch { return Number.MAX_SAFE_INTEGER; } // malformed budget: fail-closed expensive
}
function debitMilliForInner(budget: BudgetParams, tier: 0 | 1 | 2,
  amount: bigint | undefined, recipientNovel: boolean): number {
  const base = tier === 0 ? budget.baseDebitMilli.tier0
    : tier === 1 ? budget.baseDebitMilli.tier1 : budget.baseDebitMilli.tier2;
  let amountMilli = 0;
  if (amount !== undefined && amount > 0n) {
    const unit = parseAmount(budget.amountUnitBaseUnits);
    if (unit === null || unit === 0n) return Number.MAX_SAFE_INTEGER;
    const points = (amount + unit - 1n) / unit;
    amountMilli = points > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(points) * 1000;
  }
  if (!Number.isSafeInteger(base) || base < 0 ||
      !Number.isSafeInteger(budget.noveltyDebitMilli) || budget.noveltyDebitMilli < 0)
    return Number.MAX_SAFE_INTEGER;
  const total = base + amountMilli + (recipientNovel ? budget.noveltyDebitMilli : 0);
  return Math.min(total, Number.MAX_SAFE_INTEGER);
}

/* ---------------- Signed side documents ---------------- */

export interface RevocationDoc {
  v: 1; issuer: string; policyHash: string; envelopeHash: string; epoch: number;
  targetKind: "envelope" | "agent" | "capability"; targetId: string;
  nonce: string; issuedAt: number; expiresAt: number;
}
export function signRevocation(key: KeyPair, doc: RevocationDoc): Signed<RevocationDoc> {
  return signed(key, AUTO_DOMAINS.revocation, snapshotFreeze(doc));
}
export interface HaltResetDoc {
  v: 1; issuer: string; policyHash: string; envelopeHash: string; haltId: string;
  nonce: string; issuedAt: number; expiresAt: number;
}
export function signHaltReset(key: KeyPair, doc: HaltResetDoc,
  signerName?: string): Signed<HaltResetDoc> {
  const env = signed(key, AUTO_DOMAINS.haltReset, snapshotFreeze(doc));
  return signerName ? { ...env, signer: signerName } : env;
}
export interface DelegationDoc {
  v: 1; parentEnvelopeHash: string; parentAgentId: string; childAgentId: string;
  policyHash: string; epoch: number; actions: string[];
  autoTierCeiling: 0 | 1 | 2; budgetShareMilli: number;
  issuedAt: number; expiresAt: number; nonce: string;
}
export function signDelegation(key: KeyPair, doc: DelegationDoc): Signed<DelegationDoc> {
  return { ...signed(key, AUTO_DOMAINS.delegation, snapshotFreeze(doc)), signer: doc.parentAgentId };
}
export interface AutonomousWideningAckDoc {
  v: 1; issuer: string; oldPolicyHash: string; newPolicyHash: string;
  oldEnvelopeHash: string; newEnvelopeHash: string; wideningHash: string; issuedAt: number;
}
export function signAutonomousWideningAck(key: KeyPair, doc: AutonomousWideningAckDoc):
  Signed<AutonomousWideningAckDoc> {
  return signed(key, AUTO_DOMAINS.wideningAck, snapshotFreeze(doc));
}
export interface AnchorDoc {
  v: 1; policyHash: string; envelopeHash: string; epoch: number; anchorSeq: number;
  receiptCount: number; headHash: string; budgetStateHash: string; issuedAt: number;
  /** Monotonic ledger commit counter at anchor time (Round 2). A store
   * rolled back below this counter is detectable against the pin. */
  ledgerCounter?: number;
  /** Reverse-audit pass 1: total debit over the pinned prefix. Binds the
   * pruning checkpoint's totalDebitMilli to the pin (previously a forged
   * checkpoint total verified even against a genuine pin). Absent on
   * pre-pass-1 pins: verifier warns the checkpoint total is unbound. */
  totalDebitMilli?: number;
  /** Reverse-audit pass 2: budgetAvailableMilli on the head receipt at
   * the pinned count. Binds a pruning checkpoint's budgetAvailableMilli
   * when the checkpoint sits exactly at the pin (previously forgeable
   * with an empty retained log). Absent on older pins: verifier warns,
   * pruning refuses. */
  budgetAvailableMilli?: number;
}
/** Issuer-signed engine clock recovery (Round 2): the only way past an
 * idle-longer-than-skew future-clock halt. Bound to policy/envelope/root,
 * nonce single-use, target must advance the high-water mark. Refill for
 * the recovered span is normal decay, capped at budget capacity. */
export interface ClockRecoveryDoc {
  v: 1; issuer: string; policyHash: string; envelopeHash: string;
  targetMs: number; nonce: string; issuedAt: number; expiresAt: number;
}
export function signClockRecovery(key: KeyPair, doc: ClockRecoveryDoc): Signed<ClockRecoveryDoc> {
  return signed(key, AUTO_DOMAINS.clockRecovery, snapshotFreeze(doc));
}
export interface ExecutionTokenDoc {
  v: 1; snapshotHash: string; agentId: string; callId: string;
  envelopeHash: string; epoch: number; tier: number; auto: boolean;
  nonce: string; issuedAt: number; expiresAt: number;
  /** Reverse-audit pass 1: capability chain ids bound at allow time, so
   * revoking a capability between allow and execute blocks execution
   * (previously pending tokens executed after capability revocation). */
  capabilityIds: string[];
  /** Reverse-audit pass 2: named approver whose approval minted this
   * token (null on auto allows), so approver revocation between allow
   * and execute blocks execution. */
  approver: string | null;
  /** Reverse-audit pass 2/3: ledger/partition binding. A token minted
   * on one ledger partition (persisted ledgerId; pass 3) or one
   * no-store gateway instance cannot be replayed on a twin
   * partition/instance sharing the envelope and partition key. */
  ledgerBinding: string;
}
export interface AutoReceipt {
  v: 1; seq: number; kind: "decision" | "halt" | "revocation" | "halt_reset" |
    "delegation" | "envelope_install" | "clock_recovery";
  at: number; agentId: string; callId: string | null;
  verdict: string; tier: number; reasonCode: string;
  payloadHash: string | null; snapshotHash: string | null;
  debitMilli: number; budgetAvailableMilli: number;
  /** Ledger refill remainder (milli-point-ms, <1000) at receipt time.
   * Round 3: lets the offline verifier recompute refill EXACTLY across
   * envelope-install segments instead of guessing the remainder. */
  refillRemainderMilli?: number;
  /** Ledger lastRefillAt at receipt time (Round 3): refill spans are
   * measured between refill points, not receipt timestamps — admin
   * receipts (revoke/reset) do not apply refill, and measuring from
   * their timestamps would mis-recompute available-after. */
  lastRefillAt?: number;
  envelopeHash: string; epoch: number; gateReceiptHash: string | null;
  /** Reverse-audit pass 2: true only for autonomous-budget allows.
   * Lets the offline verifier enforce kind/tier/debit consistency
   * (auto debit > 0 at tier <= 2; human/admin debit == 0). Absent on
   * pre-pass-2 receipts: verifier warns, consistency is partial. */
  auto?: boolean;
  prevHash: string; receiptHash: string; signatureHex: string;
}
export const executorSnapshotHash = (p: Proposal): string => hashJson({
  agentId: p.agentId, callId: p.callId, tool: p.tool, action: p.action,
  effect: p.effect, args: p.args, amount: p.amount ?? null, mint: p.mint ?? null,
  recipient: p.recipient ?? null, irreversibleOnPerson: p.irreversibleOnPerson ?? null,
});

/* ---------------- Envelope diff / policy update ---------------- */

export interface EnvelopeDiff { widening: string[]; narrowing: string[]; }
/** Widening = anything that lets auto mode do more, faster, longer, or
 * with weaker anomaly fences. Narrowing is auto-accepted; widening needs
 * an issuer-signed ack bound to old+new policy and envelope hashes. */
export function diffAutonomousEnvelope(oldDoc: AutonomousEnvelopeDoc,
  newDoc: AutonomousEnvelopeDoc): EnvelopeDiff {
  try { return diffAutonomousEnvelopeInner(oldDoc, newDoc); }
  catch { return { widening: ["envelope doc malformed (treated as widening)"], narrowing: [] }; }
}
function diffAutonomousEnvelopeInner(oldDoc: AutonomousEnvelopeDoc,
  newDoc: AutonomousEnvelopeDoc): EnvelopeDiff {
  if (!oldDoc || !newDoc || typeof oldDoc !== "object" || typeof newDoc !== "object" ||
      !oldDoc.budget || !newDoc.budget)
    return { widening: ["envelope doc malformed (treated as widening)"], narrowing: [] };
  const widening: string[] = []; const narrowing: string[] = [];
  const W = (s: string) => widening.push(s); const N = (s: string) => narrowing.push(s);
  if (newDoc.agentId !== oldDoc.agentId) W("agentId changed");
  if (newDoc.epoch <= oldDoc.epoch) W(`epoch did not increase (${oldDoc.epoch} -> ${newDoc.epoch})`);
  if (newDoc.expiresAt > oldDoc.expiresAt) W("envelope expiry extended");
  else if (newDoc.expiresAt < oldDoc.expiresAt) N("envelope expiry shortened");
  if (newDoc.autoTierCeiling > oldDoc.autoTierCeiling) W("autoTierCeiling raised");
  else if (newDoc.autoTierCeiling < oldDoc.autoTierCeiling) N("autoTierCeiling lowered");
  for (const a of newDoc.actions) if (!oldDoc.actions.includes(a)) W(`action added: ${a}`);
  for (const a of oldDoc.actions) if (!newDoc.actions.includes(a)) N(`action removed: ${a}`);
  const ob = oldDoc.budget, nb = newDoc.budget;
  if (nb.capacityMilli > ob.capacityMilli) W("budget capacity raised");
  else if (nb.capacityMilli < ob.capacityMilli) N("budget capacity lowered");
  if (nb.refillMilliPerSecond > ob.refillMilliPerSecond) W("budget refill rate raised (budget refills faster)");
  if (nb.perActionDebitCapMilli > ob.perActionDebitCapMilli) W("per-action debit cap raised");
  if (parseAmount(nb.amountUnitBaseUnits)! > parseAmount(ob.amountUnitBaseUnits)!)
    W("amountUnit raised (same amount debits less)");
  for (const f of ["tier0","tier1","tier2"] as const)
    if (nb.baseDebitMilli[f] < ob.baseDebitMilli[f]) W(`base debit ${f} lowered`);
  if (nb.noveltyDebitMilli < ob.noveltyDebitMilli) W("novelty debit lowered");
  const oa = oldDoc.anomaly, na = newDoc.anomaly;
  if (na.velocityMaxAutoActions > oa.velocityMaxAutoActions) W("velocity max raised");
  if (na.velocityWindowMs < oa.velocityWindowMs) W("velocity window shortened");
  if (na.refusalMax > oa.refusalMax) W("refusal max raised");
  if (na.refusalWindowMs < oa.refusalWindowMs) W("refusal window shortened");
  if (na.churnMaxNewRecipients > oa.churnMaxNewRecipients) W("recipient churn max raised");
  if (na.churnWindowMs < oa.churnWindowMs) W("churn window shortened");
  if (na.spikeFactor > oa.spikeFactor) W("amount spike factor raised (spikes tolerated longer)");
  if (parseAmount(na.spikeMinAmount)! > parseAmount(oa.spikeMinAmount)!) W("amount spike minimum raised");
  if (newDoc.executionTokenTtlMs > oldDoc.executionTokenTtlMs) W("execution token TTL extended");
  if (newDoc.maxDelegationDepth > oldDoc.maxDelegationDepth) W("maxDelegationDepth raised");
  if (newDoc.maxClockSkewMs > oldDoc.maxClockSkewMs) W("maxClockSkewMs raised");
  if (newDoc.askFirstAutoGranted === true && oldDoc.askFirstAutoGranted !== true)
    W("askFirstAutoGranted added (Tier 2 auto above ask-first bound)");
  else if (newDoc.askFirstAutoGranted !== true && oldDoc.askFirstAutoGranted === true)
    N("askFirstAutoGranted removed");
  const oldBound = oldDoc.askFirstAutoMaxAmount === undefined ? null
    : parseAmount(oldDoc.askFirstAutoMaxAmount)!;
  const newBound = newDoc.askFirstAutoMaxAmount === undefined ? null
    : parseAmount(newDoc.askFirstAutoMaxAmount)!;
  if (oldBound !== null && newBound === null && newDoc.askFirstAutoGranted === true)
    W("askFirstAutoMaxAmount bound removed (boolean grant unbounded)");
  else if (oldBound !== null && newBound !== null && newBound > oldBound)
    W("askFirstAutoMaxAmount bound raised");
  else if (newBound !== null && (oldBound === null || newBound < oldBound))
    N("askFirstAutoMaxAmount bound added/lowered");
  return { widening, narrowing };
}

function wideningAckProblem(ack: Signed<AutonomousWideningAckDoc>, input: {
  issuer: string; issuerPublicKeyHex: string; oldPolicyHash: string; newPolicyHash: string;
  oldEnvelopeHash: string; newEnvelopeHash: string; widening: string[];
}): string | null {
  try {
    const snap = snapshotFreeze(ack);
    const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.wideningAck, "autonomous widening ack");
    if (problem) return problem;
    const doc = snap.doc;
    const strict = strictKeys(doc, ["v","issuer","oldPolicyHash","newPolicyHash",
      "oldEnvelopeHash","newEnvelopeHash","wideningHash","issuedAt"], "autonomous widening ack doc");
    if (strict) return strict;
    if (doc.v !== 1 || doc.issuer !== input.issuer) return "widening ack issuer mismatch";
    if (doc.oldPolicyHash !== input.oldPolicyHash) return "widening ack does not name the old policy hash";
    if (doc.newPolicyHash !== input.newPolicyHash) return "widening ack does not name the new policy hash";
    if (doc.oldEnvelopeHash !== input.oldEnvelopeHash) return "widening ack does not name the old envelope hash";
    if (doc.newEnvelopeHash !== input.newEnvelopeHash) return "widening ack does not name the new envelope hash";
    if (doc.wideningHash !== hashJson([...input.widening].sort()))
      return "widening ack does not name the exact widening list";
    if (snap.signer !== doc.issuer) return "widening ack signer label does not match issuer";
    if (snap.publicKeyHex !== input.issuerPublicKeyHex ||
        !verifyDoc(input.issuerPublicKeyHex, AUTO_DOMAINS.wideningAck, doc, snap.signatureHex))
      return "widening ack signature does not verify for the issuer";
    return null;
  } catch (e) { return `widening ack malformed: ${errorText(e)}`; }
}

/** Policy + envelope update as one governed step. Policy widening goes
 * through the existing compilePolicyUpdate (its own signed ack); envelope
 * widening additionally requires an AutonomousWideningAckDoc. Narrowing
 * on both sides is auto-accepted. The host builds a successor gate
 * (gate inheritance rules apply) and a new gateway ON THE SAME
 * autonomous store: successor inheritance adopts budget/halt/
 * revocations/burns (widening ack required when the envelope widens),
 * so rotation no longer refills the risk budget. Without a store the
 * Round 1 fence stands: a fresh gateway starts with a fresh ledger. */
/** Verify an issuer policy-widening ack (same binding compilePolicyUpdate
 * enforces), for bare-constructor successor inheritance. */
function policyWideningAckProblem(ack: Signed<WideningAckDoc>, input: {
  issuer: string; issuerPublicKeyHex: string; oldPolicyHash: string;
  newPolicyHash: string; widening: string[]; oldIssuedAt: number;
  newIssuedAt: number; approvalMaxAgeMs: number;
}): string | null {
  try {
    const snap = snapshotFreeze(ack);
    const problem = signedEnvelopeProblem(snap, DOMAINS.wideningAck, "policy widening ack");
    if (problem) return problem;
    const doc = snap.doc;
    const strict = strictKeys(doc, ["v","issuer","oldPolicyHash","newPolicyHash",
      "wideningHash","issuedAt"], "policy widening ack doc");
    if (strict) return strict;
    if (doc.v !== 1 || doc.issuer !== input.issuer) return "ack issuer mismatch";
    if (doc.oldPolicyHash !== input.oldPolicyHash) return "ack does not name the old policy hash";
    if (doc.newPolicyHash !== input.newPolicyHash) return "ack does not name the new policy hash";
    if (doc.wideningHash !== hashJson([...input.widening].sort()))
      return "ack does not name the exact widening list";
    if (!Number.isSafeInteger(doc.issuedAt) || doc.issuedAt < input.oldIssuedAt ||
        doc.issuedAt > input.newIssuedAt + input.approvalMaxAgeMs ||
        input.newIssuedAt - doc.issuedAt > input.approvalMaxAgeMs)
      return "ack is stale or future-dated relative to the successor policy";
    if (snap.signer !== doc.issuer) return "ack signer label does not match issuer";
    if (snap.publicKeyHex !== input.issuerPublicKeyHex ||
        !verifyDoc(input.issuerPublicKeyHex, DOMAINS.wideningAck, doc, snap.signatureHex))
      return "ack signature does not verify for the issuer";
    return null;
  } catch (e) { return `ack malformed: ${errorText(e)}`; }
}

export function compileAutonomousPolicyUpdate(input: {
  previousPolicy: CompiledPolicy; signedNextPolicy: Signed<PolicyDoc>;
  trustedIssuers: { get(k: string): string | undefined };
  policyWideningAck?: Signed<WideningAckDoc>;
  previousEnvelope: CompiledEnvelope; signedNextEnvelope: Signed<AutonomousEnvelopeDoc>;
  envelopeWideningAck?: Signed<AutonomousWideningAckDoc>;
}): { policy: CompiledPolicy; envelope: CompiledEnvelope;
  policyDiff: ReturnType<typeof diffPolicy>; envelopeDiff: EnvelopeDiff } {
  const { policy, diff: policyDiff } = compilePolicyUpdate(
    input.previousPolicy, input.signedNextPolicy, input.trustedIssuers, input.policyWideningAck);
  const envelope = compileAutonomousEnvelope(input.signedNextEnvelope, policy);
  const envelopeDiff = diffAutonomousEnvelope(input.previousEnvelope.doc, envelope.doc);
  if (envelopeDiff.widening.length > 0) {
    if (!input.envelopeWideningAck)
      bad(`autonomous envelope update widens authority without signed acknowledgement: ${envelopeDiff.widening.join("; ")}`);
    const problem = wideningAckProblem(input.envelopeWideningAck!, {
      issuer: policy.doc.issuer, issuerPublicKeyHex: policy.issuerPublicKeyHex,
      oldPolicyHash: input.previousPolicy.policyHash, newPolicyHash: policy.policyHash,
      oldEnvelopeHash: input.previousEnvelope.envelopeHash, newEnvelopeHash: envelope.envelopeHash,
      widening: envelopeDiff.widening });
    if (problem) bad(`autonomous widening ack refused: ${problem}`);
  }
  return { policy, envelope, policyDiff, envelopeDiff };
}

/* ---------------- Anchor pin verification ---------------- */

export interface AnchorCheck { ok: boolean; stale: boolean; problems: string[];
  /** Non-fatal trust labels (e.g. checkpoint fields the pin does not bind). */
  warnings: string[]; }
/** Verify a signed anchor pin against a receipt log. Detects truncation
 * (log shorter than pin), fork/rewrite (head at pin count differs, or any
 * receipt hash/signature in the pinned prefix is broken), and flags a
 * stale pin (too old, or log has grown far past it). The pin only helps
 * if the host stored it somewhere the log writer cannot rewrite. */
export function verifyAnchorPin(pin: Signed<AnchorDoc>, receipts: AutoReceipt[],
  opts: { checkerPublicKeyHex: string; now: number; maxAgeMs: number; maxLagReceipts?: number;
    expectedBudgetStateHash?: string;
    /** Reverse-audit pass 2: bind the pin to the policy/envelope the
     * caller expects; without these the pin only proves SOME log the
     * checker anchored, not this policy/envelope's log. */
    expectedPolicyHash?: string; expectedEnvelopeHash?: string;
    /** Round 3: checkpoint a pruned log chains from. Pin counts are
     * total counts (checkpoint + retained). A pin below the checkpoint
     * cannot have its head re-verified from retained receipts and is
     * reported, never silently accepted. */
    checkpoint?: ReceiptCheckpoint }): AnchorCheck {
  const problems: string[] = [];
  const warnings: string[] = [];
  let stale = false;
  try {
    // Caller opts are numeric inputs too (v0.7.7 RA): NaN now/maxAgeMs/
    // maxLagReceipts comparisons are all false and silently disabled
    // stale/lag checks. Malformed opts fail closed.
    if (!opts || typeof opts !== "object" ||
        !Number.isSafeInteger(opts.now) || opts.now < 0 ||
        !Number.isSafeInteger(opts.maxAgeMs) || opts.maxAgeMs < 0 ||
        (opts.maxLagReceipts !== undefined &&
          (!Number.isSafeInteger(opts.maxLagReceipts) || opts.maxLagReceipts < 0)))
      return { ok: false, stale: false,
        problems: ["anchor verifier opts malformed (now/maxAgeMs/maxLagReceipts must be non-negative safe integers)"],
        warnings };
    const snap = snapshotFreeze(pin);
    const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.anchor, "anchor pin");
    if (problem) return { ok: false, stale: false, problems: [problem], warnings };
    const doc = snap.doc;
    const strict = strictKeys(doc, ["v","policyHash","envelopeHash","epoch","anchorSeq",
      "receiptCount","headHash","budgetStateHash","issuedAt","ledgerCounter",
      "totalDebitMilli","budgetAvailableMilli"], "anchor doc");
    if (strict) return { ok: false, stale: false, problems: [strict], warnings };
    if (!Number.isSafeInteger(doc.receiptCount) || doc.receiptCount < 0)
      problems.push("anchor pin receiptCount is not a non-negative safe integer");
    if (doc.v !== 1 || !isHex64(doc.policyHash) || !isHex64(doc.envelopeHash) ||
        !isHex64(doc.headHash) || !isHex64(doc.budgetStateHash) ||
        !Number.isSafeInteger(doc.epoch) || doc.epoch < 1 ||
        !Number.isSafeInteger(doc.anchorSeq) || doc.anchorSeq < 1)
      problems.push("anchor pin fields malformed (version/hash/epoch/anchorSeq grammar)");
    if (opts.checkpoint &&
        (!(opts.checkpoint.budgetAvailableMilli === null ||
           (Number.isSafeInteger(opts.checkpoint.budgetAvailableMilli) &&
            opts.checkpoint.budgetAvailableMilli >= 0)) ||
         !(opts.checkpoint.at === null ||
           (Number.isSafeInteger(opts.checkpoint.at) && opts.checkpoint.at >= 0)) ||
         !Number.isSafeInteger(opts.checkpoint.refillRemainderMilli) ||
         opts.checkpoint.refillRemainderMilli < 0 ||
         opts.checkpoint.refillRemainderMilli > 999))
      problems.push("pruning checkpoint fields malformed (budget/at/remainder grammar)");
    if (!Number.isSafeInteger(doc.issuedAt) || doc.issuedAt > opts.now)
      problems.push("anchor pin issuedAt is future/malformed at verification time");
    if (doc.totalDebitMilli !== undefined &&
        (!Number.isSafeInteger(doc.totalDebitMilli) || doc.totalDebitMilli < 0))
      problems.push("anchor pin totalDebitMilli malformed");
    if (opts.checkpoint && doc.totalDebitMilli === undefined)
      warnings.push("checkpoint totalDebitMilli is not bound by this pin (pre-pass-1 pin without totalDebitMilli); checkpoint total is trusted, not verified");
    if (opts.checkpoint && doc.budgetAvailableMilli === undefined)
      warnings.push("checkpoint budgetAvailableMilli is not bound by this pin (pre-pass-2 pin without budgetAvailableMilli); checkpoint budget is trusted, not verified");
    if (opts.checkpoint)
      warnings.push("checkpoint at/refillRemainder are store-trusted; count/head verify against the pin, totalDebit/budgetAvailable verify only when the pin carries them and the checkpoint sits at the pinned count (otherwise retained-receipt recomputation is the check)");
    if (opts.expectedBudgetStateHash === undefined)
      warnings.push("anchor budgetStateHash not checked (no expectedBudgetStateHash supplied): the pin's budget-state commitment is unverified by this call");
    if (opts.expectedPolicyHash === undefined || opts.expectedEnvelopeHash === undefined)
      warnings.push("anchor pin not bound to an expected policy/envelope hash by this call: it proves a checker-anchored log, not necessarily this policy/envelope's log");
    if (opts.expectedPolicyHash !== undefined && doc.policyHash !== opts.expectedPolicyHash)
      problems.push("anchor pin policyHash does not match the expected policy");
    if (opts.expectedEnvelopeHash !== undefined && doc.envelopeHash !== opts.expectedEnvelopeHash)
      problems.push("anchor pin envelopeHash does not match the expected envelope");
    if (doc.budgetAvailableMilli !== undefined &&
        (!Number.isSafeInteger(doc.budgetAvailableMilli) || doc.budgetAvailableMilli < 0))
      problems.push("anchor pin budgetAvailableMilli malformed");
    if (opts.checkpoint && doc.budgetAvailableMilli !== undefined &&
        opts.checkpoint.receiptCount === doc.receiptCount &&
        opts.checkpoint.budgetAvailableMilli !== doc.budgetAvailableMilli)
      problems.push(`checkpoint budgetAvailableMilli ${opts.checkpoint.budgetAvailableMilli} does not match pin budgetAvailableMilli ${doc.budgetAvailableMilli} (checkpoint budget forged)`);
    if (snap.publicKeyHex !== opts.checkerPublicKeyHex ||
        !verifyDoc(opts.checkerPublicKeyHex, AUTO_DOMAINS.anchor, doc, snap.signatureHex))
      problems.push("anchor pin signature does not verify for the pinned checker key");
    if (opts.now - doc.issuedAt > opts.maxAgeMs) {
      stale = true; problems.push(`anchor pin is stale: issued ${opts.now - doc.issuedAt}ms ago, max age ${opts.maxAgeMs}ms`);
    }
    const base = opts.checkpoint?.receiptCount ?? 0;
    const total = base + receipts.length;
    if (opts.maxLagReceipts !== undefined && total - doc.receiptCount > opts.maxLagReceipts) {
      stale = true; problems.push(`anchor pin lags the log by ${total - doc.receiptCount} receipts (max ${opts.maxLagReceipts})`);
    }
    if (opts.expectedBudgetStateHash !== undefined &&
        opts.expectedBudgetStateHash !== doc.budgetStateHash)
      problems.push("anchor pin budget state hash does not match the expected budget state");
    if (total < doc.receiptCount) {
      problems.push(`receipt log truncated: ${total} receipts present (checkpoint ${base} + retained ${receipts.length}), pin anchors ${doc.receiptCount}`);
      return { ok: false, stale, problems, warnings };
    }
    if (doc.receiptCount < base) {
      problems.push(`anchor pin count ${doc.receiptCount} is below the pruning checkpoint ${base}; its head was pruned and cannot be re-verified from retained receipts`);
      return { ok: false, stale, problems, warnings };
    }
    let prev = opts.checkpoint?.headHash ?? "0".repeat(64);
    const verifyUpTo = doc.receiptCount - base;
    for (let i = 0; i < verifyUpTo; i++) {
      const r = receipts[i];
      if (r.seq !== base + i) { problems.push(`receipt ${base + i}: seq ${r.seq} breaks the chain (fork/reorder)`); break; }
      if (r.prevHash !== prev) { problems.push(`receipt ${base + i}: prevHash breaks the chain (fork/rewrite)`); break; }
      const { receiptHash, signatureHex, ...unsigned } = r;
      if (hashJson(unsigned) !== receiptHash) {
        problems.push(`receipt ${base + i}: receiptHash does not recompute (tampered)`); break;
      }
      if (!verifyDoc(opts.checkerPublicKeyHex, AUTO_DOMAINS.receipt,
          { ...unsigned, receiptHash }, signatureHex)) {
        problems.push(`receipt ${base + i}: signature does not verify`); break;
      }
      prev = receiptHash;
    }
    const headAtPin = doc.receiptCount === 0 ? "0".repeat(64)
      : doc.receiptCount === base ? (opts.checkpoint?.headHash ?? "0".repeat(64))
      : receipts[verifyUpTo - 1]?.receiptHash;
    if (headAtPin !== doc.headHash)
      problems.push("receipt log head at the pinned count does not match the pin (fork or truncation-and-rewrite)");
    if (doc.totalDebitMilli !== undefined && Number.isSafeInteger(doc.receiptCount)) {
      const prefixDebit = (opts.checkpoint?.totalDebitMilli ?? 0) +
        receipts.slice(0, Math.max(0, verifyUpTo))
          .reduce((sum, r) => sum + (Number.isSafeInteger(r?.debitMilli) ? r.debitMilli : 0), 0);
      if (prefixDebit !== doc.totalDebitMilli)
        problems.push(`pinned-prefix total debit ${prefixDebit} does not match pin totalDebitMilli ${doc.totalDebitMilli} (checkpoint/log debit forged or rewritten)`);
    }
  } catch (e) { problems.push(`anchor pin malformed: ${errorText(e)}`); }
  return { ok: problems.length === 0, stale, problems, warnings };
}

/* ---------------- Shared ledger (parent + children) ---------------- */

interface ChildEntry {
  childAgentId: string; envelopeHash: string; shareRemainingMilli: number;
  expiresAt: number; released: boolean;
  /** Delegating entry's envelope hash, or null when delegated by root.
   * On expiry/revocation sweep the unspent share returns to this entry
   * (if still live) instead of leaking to root unreserved. */
  parentEntryHash: string | null;
  ancestorEnvelopeHashes: string[]; ancestorAgentIds: string[];
  /** Delegated envelope doc + depth, persisted so the child gateway can
   * be resumed after a restart instead of locking the reservation
   * until expiry. */
  doc: AutonomousEnvelopeDoc; delegationDepthRemaining: number;
  /** Reverse-audit pass 2: the signed delegation doc itself, persisted
   * so resume derives the child envelope from it (hash-bound to
   * envelopeHash) instead of trusting the unsigned entry doc/ancestors.
   * Absent on pre-pass-2 entries: resume refuses (re-delegate). */
  delegationDoc?: DelegationDoc;
}
type HaltKind = "velocity" | "churn" | "spike" | "refusal";
interface HaltState {
  haltId: string; reason: string; at: number; kind: HaltKind;
  /** Refusal-burst halts only (Round 2 liveness): auto mode resumes at
   * this logical time without a signed reset, so an attacker spraying
   * malformed proposals cannot permanently DoS autonomous mode. The
   * suspension still holds while the spray continues. Velocity/churn/
   * spike halts have no auto-resume: signed reset only. */
  autoResumeAt?: number;
}
interface Ledger {
  /** Reverse-audit pass 3: random identity of THIS ledger partition,
   * generated at ledger creation and persisted in the store. Execution
   * tokens bind to it, so a twin partition (distinct store, same
   * partition key) cannot execute another partition's token, while a
   * restart on the same store keeps the binding. */
  ledgerId: string;
  /** Root binding: the issuer-signed envelope this ledger belongs to.
   * Child gateways share the ledger but carry their own envelope. */
  rootPolicyHash: string; rootEnvelopeHash: string; rootAgentId: string;
  rootEpoch: number; rootEnvelopeDoc: AutonomousEnvelopeDoc;
  /** Reverse-audit pass 2: root policy doc persisted (hash-bound to
   * rootPolicyHash) so bare-constructor successor inheritance can diff
   * policy widening in code instead of trusting the host to use the
   * governed compile path. Null only on pre-pass-2 stored ledgers:
   * policy rotation then refuses until a same-policy restart backfills. */
  rootPolicyDoc: PolicyDoc | null;
  /** Monotonic commit counter (Round 2 persistence). Every mutating
   * operation commits counter+1 through the store; a store presenting a
   * lower counter than this gateway has seen is a rollback: fail closed. */
  counter: number;
  availableMilli: number; reservedMilli: number; refillRemainder: number;
  lastRefillAt: number; highWaterMs: number;
  halt: HaltState | null;
  receipts: AutoReceipt[]; anchorSeq: number;
  burnedCalls: Set<string>; burnedPresenterNonces: Set<string>;
  burnedExecutionNonces: Set<string>; adminNonces: Set<string>;
  burnedCertNonces: Set<string>; burnedApprovalNonces: Set<string>;
  revokedEnvelopeHashes: Set<string>; revokedAgents: Map<string, number>;
  revokedCapabilities: Set<string>;
  knownRecipients: Set<string>; // `${agentId}:${recipient}`
  autoAllowTimes: number[]; refusalTimes: number[]; resetTimes: number[];
  newRecipientEvents: { key: string; at: number }[];
  amountBaseline: Map<string, string[]>; // `${agentId}:${action}` -> amounts
  /** Spend events for EVERY gateway allow (auto Tier 0/1/2 and human),
   * Round 2: combined period/global/call caps are checked against the
   * union of gate spend and this list (deduped by callKey), so a Tier 2
   * auto spend cannot be split past a cap by a later human/Tier 1 allow,
   * and cap accounting survives a gate-store restart. */
  spendEvents: SpendEvent[];
  children: ChildEntry[];
  /** Round 3 receipt pruning checkpoint: receipts below an anchor pin
   * may be dropped; seq/prevHash/total-debit continue from here.
   * Burns are NEVER pruned (replay fence is ledger-lifetime). */
  prunedReceiptCount: number; prunedHeadHash: string;
  prunedTotalDebitMilli: number; prunedBudgetAvailableMilli: number | null;
  prunedAt: number | null; prunedRefillRemainderMilli: number;
}
const newLedger = (envelope: CompiledEnvelope, policyDoc: PolicyDoc | null = null): Ledger => ({
  ledgerId: randomUUID(),
  rootPolicyHash: envelope.doc.policyHash, rootEnvelopeHash: envelope.envelopeHash,
  rootAgentId: envelope.doc.agentId, rootEpoch: envelope.doc.epoch,
  rootEnvelopeDoc: envelope.doc, rootPolicyDoc: policyDoc, counter: 0,
  availableMilli: envelope.doc.budget.capacityMilli, reservedMilli: 0,
  refillRemainder: 0, lastRefillAt: 0, highWaterMs: 0, halt: null,
  receipts: [], anchorSeq: 0,
  burnedCalls: new Set(), burnedPresenterNonces: new Set(),
  burnedExecutionNonces: new Set(), adminNonces: new Set(),
  burnedCertNonces: new Set(), burnedApprovalNonces: new Set(),
  revokedEnvelopeHashes: new Set(), revokedAgents: new Map(),
  revokedCapabilities: new Set(), knownRecipients: new Set(),
  autoAllowTimes: [], refusalTimes: [], resetTimes: [], newRecipientEvents: [],
  amountBaseline: new Map(), spendEvents: [], children: [],
  prunedReceiptCount: 0, prunedHeadHash: "0".repeat(64),
  prunedTotalDebitMilli: 0, prunedBudgetAvailableMilli: null,
  prunedAt: null, prunedRefillRemainderMilli: 0,
});

/* ---- Round 2 persistence: serialized ledger + store seam ----
 * Mirrors src/store.ts patterns: signed state envelope (optional state
 * key; unsigned state is host-file trust and labelled as such), atomic
 * tmp+rename commit under a token lock file with stale-lock recovery and
 * lock-loss abort, monotonic counter enforced by the store itself, and
 * successor inheritance (a higher-epoch envelope adopts budget / halt /
 * revocations / burns instead of refilling). Two gateways on one store
 * SHARE the ledger: every mutating op reloads if the store counter moved
 * and commits counter+1 inside one store transaction, so budget is never
 * doubled. Restart reloads the same state: no refill, halt and
 * revocations survive. A store rolled back to an older counter is
 * detected by any gateway that saw the higher counter, by an explicit
 * storeCounterPin, or against an anchor pin's ledgerCounter; a fresh
 * gateway with no pin cannot detect a whole-file rollback — that needs
 * the pin stored where the log writer cannot rewrite it (same fence as
 * the anchor pin). */
export interface SerializedLedger {
  v: 1;
  /** Pass 3 ledger partition identity (absent on pre-pass-3 ledgers:
   * backfilled and persisted on first restart under this build;
   * pre-pass-3 execution tokens refuse, TTL <= 1h). */
  ledgerId?: string;
  rootPolicyHash: string; rootEnvelopeHash: string; rootAgentId: string;
  rootEpoch: number; rootEnvelopeDoc: AutonomousEnvelopeDoc;
  rootPolicyDoc?: PolicyDoc | null; counter: number;
  availableMilli: number; reservedMilli: number; refillRemainder: number;
  lastRefillAt: number; highWaterMs: number; halt: HaltState | null;
  receipts: AutoReceipt[]; anchorSeq: number;
  burnedCalls: string[]; burnedPresenterNonces: string[];
  burnedExecutionNonces: string[]; adminNonces: string[];
  burnedCertNonces: string[]; burnedApprovalNonces: string[];
  revokedEnvelopeHashes: string[]; revokedAgents: [string, number][];
  revokedCapabilities: string[]; knownRecipients: string[];
  autoAllowTimes: number[]; refusalTimes: number[]; resetTimes: number[];
  newRecipientEvents: { key: string; at: number }[];
  amountBaseline: [string, string[]][]; spendEvents: SpendEvent[];
  children: ChildEntry[];
  prunedReceiptCount?: number; prunedHeadHash?: string;
  prunedTotalDebitMilli?: number; prunedBudgetAvailableMilli?: number | null;
  prunedAt?: number | null; prunedRefillRemainderMilli?: number;
}
export interface StoredAutonomousState { v: 1; counter: number; state: SerializedLedger; }
export interface AutonomousStateStore {
  readonly label: string;
  /** Atomic read-modify-write for one partition. The callback receives
   * the stored state (or null) and returns the result plus the next
   * state to commit (or null to commit nothing). Implementations must
   * refuse a next counter that does not strictly increase. */
  transact<T>(key: string, fn: (stored: StoredAutonomousState | null) =>
    { result: T; next: StoredAutonomousState | null }): T;
  snapshot(key: string): StoredAutonomousState | null;
}
const serializeLedger = (l: Ledger): SerializedLedger => ({
  v: 1, ledgerId: l.ledgerId, rootPolicyHash: l.rootPolicyHash, rootEnvelopeHash: l.rootEnvelopeHash,
  rootAgentId: l.rootAgentId, rootEpoch: l.rootEpoch,
  rootEnvelopeDoc: structuredClone(l.rootEnvelopeDoc),
  rootPolicyDoc: l.rootPolicyDoc ? structuredClone(l.rootPolicyDoc) : null,
  counter: l.counter,
  availableMilli: l.availableMilli, reservedMilli: l.reservedMilli,
  refillRemainder: l.refillRemainder, lastRefillAt: l.lastRefillAt,
  highWaterMs: l.highWaterMs, halt: l.halt ? { ...l.halt } : null,
  receipts: structuredClone(l.receipts), anchorSeq: l.anchorSeq,
  burnedCalls: [...l.burnedCalls].sort(),
  burnedPresenterNonces: [...l.burnedPresenterNonces].sort(),
  burnedExecutionNonces: [...l.burnedExecutionNonces].sort(),
  adminNonces: [...l.adminNonces].sort(),
  burnedCertNonces: [...l.burnedCertNonces].sort(),
  burnedApprovalNonces: [...l.burnedApprovalNonces].sort(),
  revokedEnvelopeHashes: [...l.revokedEnvelopeHashes].sort(),
  revokedAgents: [...l.revokedAgents.entries()].sort(),
  revokedCapabilities: [...l.revokedCapabilities].sort(),
  knownRecipients: [...l.knownRecipients].sort(),
  autoAllowTimes: [...l.autoAllowTimes], refusalTimes: [...l.refusalTimes],
  resetTimes: [...l.resetTimes],
  newRecipientEvents: structuredClone(l.newRecipientEvents),
  amountBaseline: [...l.amountBaseline.entries()].sort()
    .map(([k, v]) => [k, [...v]] as [string, string[]]),
  spendEvents: structuredClone(l.spendEvents),
  children: structuredClone(l.children),
  prunedReceiptCount: l.prunedReceiptCount, prunedHeadHash: l.prunedHeadHash,
  prunedTotalDebitMilli: l.prunedTotalDebitMilli,
  prunedBudgetAvailableMilli: l.prunedBudgetAvailableMilli,
  prunedAt: l.prunedAt, prunedRefillRemainderMilli: l.prunedRefillRemainderMilli,
});
function deserializeLedger(s: SerializedLedger): Ledger {
  // Shape-validate: malformed stored state fails closed, never coerces
  // into fresh authority (same rule as store.ts policyStateShapeProblem).
  const badState = (m: string): never => {
    throw new AutonomousError(`stored autonomous ledger refused: ${m}`);
  };
  if (!s || typeof s !== "object" || s.v !== 1) badState("version/shape");
  if (s.ledgerId !== undefined && !isCleanString(s.ledgerId))
    badState("ledgerId malformed");
  for (const f of ["counter","availableMilli","reservedMilli","refillRemainder",
    "lastRefillAt","highWaterMs","anchorSeq","rootEpoch"] as const)
    if (!Number.isSafeInteger(s[f])) badState(`${f} must be a safe integer`);
  if (s.availableMilli < 0 || s.reservedMilli < 0) badState("negative budget/reservation");
  for (const f of ["burnedCalls","burnedPresenterNonces","burnedExecutionNonces",
    "adminNonces","burnedCertNonces","burnedApprovalNonces","revokedEnvelopeHashes",
    "revokedCapabilities","knownRecipients"] as const)
    if (!Array.isArray(s[f]) || !s[f].every((x) => typeof x === "string"))
      badState(`${f} must be a list of strings`);
  if (!Array.isArray(s.receipts) || !Array.isArray(s.children) ||
      !Array.isArray(s.spendEvents) || !Array.isArray(s.revokedAgents) ||
      !Array.isArray(s.amountBaseline))
    badState("receipts/children/spend/revocations/baseline must be lists");
  if (!isHex64(s.rootPolicyHash) || !isHex64(s.rootEnvelopeHash) ||
      !isCleanString(s.rootAgentId) || !s.rootEnvelopeDoc ||
      typeof s.rootEnvelopeDoc !== "object")
    badState("root binding malformed");
  if ((s.prunedReceiptCount !== undefined &&
        (!Number.isSafeInteger(s.prunedReceiptCount) || s.prunedReceiptCount < 0)) ||
      (s.prunedHeadHash !== undefined && !isHex64(s.prunedHeadHash)) ||
      (s.prunedTotalDebitMilli !== undefined &&
        (!Number.isSafeInteger(s.prunedTotalDebitMilli) || s.prunedTotalDebitMilli < 0)))
    badState("pruning checkpoint malformed");
  if (s.receipts.length > 0 && (s.prunedReceiptCount ?? 0) > 0 &&
      s.receipts[0].seq !== s.prunedReceiptCount)
    badState("first retained receipt seq does not continue the pruning checkpoint");
  const reservedSum = s.children.filter((c) => !c.released)
    .reduce((sum, c) => sum + c.shareRemainingMilli, 0);
  if (reservedSum !== s.reservedMilli)
    badState(`reservedMilli ${s.reservedMilli} != sum of live child shares ${reservedSum} (accounting fork)`);
  // Reverse-audit pass 1: bind the stored root doc to its hash/binding
  // fields and enforce budget invariants, so an unsigned-store rewrite
  // cannot widen root budget params / mint available / forge child
  // shares without also breaking the envelope binding the gateway checks.
  const rd = s.rootEnvelopeDoc;
  let rootDocHash: string | null = null;
  try { rootDocHash = hashJson(rd); } catch { rootDocHash = null; }
  if (rootDocHash !== s.rootEnvelopeHash)
    badState("root envelope doc does not hash to rootEnvelopeHash (stored root doc rewritten)");
  if (rd.epoch !== s.rootEpoch || rd.agentId !== s.rootAgentId ||
      rd.policyHash !== s.rootPolicyHash)
    badState("root envelope doc binding fields mismatch stored root binding");
  const capacity = rd.budget?.capacityMilli;
  if (!Number.isSafeInteger(capacity) || capacity <= 0)
    badState("root envelope budget capacity malformed");
  if (s.availableMilli > capacity)
    badState("availableMilli exceeds root budget capacity (minted budget)");
  if (s.reservedMilli > s.availableMilli)
    badState("reservedMilli exceeds availableMilli (accounting fork)");
  if (s.rootPolicyDoc !== undefined && s.rootPolicyDoc !== null) {
    let policyDocHash: string | null = null;
    try { policyDocHash = hashJson(s.rootPolicyDoc); } catch { policyDocHash = null; }
    if (policyDocHash !== s.rootPolicyHash)
      badState("root policy doc does not hash to rootPolicyHash (stored root policy rewritten)");
  }
  for (const c of s.children) {
    if (!c || typeof c !== "object" || !isCleanString(c.childAgentId) ||
        !isHex64(c.envelopeHash) ||
        !Number.isSafeInteger(c.shareRemainingMilli) || c.shareRemainingMilli < 0 ||
        !Number.isSafeInteger(c.expiresAt) || typeof c.released !== "boolean" ||
        !c.doc || typeof c.doc !== "object" ||
        !Number.isSafeInteger(c.delegationDepthRemaining) ||
        c.delegationDepthRemaining < 0 ||
        !(c.parentEntryHash === null || isHex64(c.parentEntryHash)) ||
        !Array.isArray(c.ancestorEnvelopeHashes) ||
        !c.ancestorEnvelopeHashes.every((h) => isHex64(h)) ||
        !Array.isArray(c.ancestorAgentIds) ||
        !c.ancestorAgentIds.every((a) => isCleanString(a)))
      badState("child delegation entry malformed");
    if (c.delegationDoc !== undefined) {
      const dd = c.delegationDoc;
      let ddHash: string | null = null;
      try { ddHash = hashJson({ delegation: dd }); } catch { ddHash = null; }
      if (ddHash !== c.envelopeHash || dd.childAgentId !== c.childAgentId ||
          dd.expiresAt !== c.expiresAt ||
          !Number.isSafeInteger(dd.budgetShareMilli) ||
          c.shareRemainingMilli > dd.budgetShareMilli)
        badState("child delegation doc does not bind entry hash/agent/expiry/share (stored entry rewritten)");
    }
  }
  if (s.halt !== null && s.halt !== undefined &&
      (typeof s.halt !== "object" || !isHex64(s.halt.haltId) ||
       typeof s.halt.reason !== "string" || !Number.isSafeInteger(s.halt.at)))
    badState("halt state malformed");
  for (const f of ["autoAllowTimes","refusalTimes","newRecipientEvents"] as const)
    if (!Array.isArray(s[f])) badState(`${f} must be a list`);
  return {
    ledgerId: s.ledgerId ?? randomUUID(),
    rootPolicyHash: s.rootPolicyHash, rootEnvelopeHash: s.rootEnvelopeHash,
    rootAgentId: s.rootAgentId, rootEpoch: s.rootEpoch,
    rootEnvelopeDoc: structuredClone(s.rootEnvelopeDoc),
    rootPolicyDoc: s.rootPolicyDoc ? structuredClone(s.rootPolicyDoc) : null,
    counter: s.counter,
    availableMilli: s.availableMilli, reservedMilli: s.reservedMilli,
    refillRemainder: s.refillRemainder, lastRefillAt: s.lastRefillAt,
    highWaterMs: s.highWaterMs, halt: s.halt ? { ...s.halt } : null,
    receipts: structuredClone(s.receipts), anchorSeq: s.anchorSeq,
    burnedCalls: new Set(s.burnedCalls),
    burnedPresenterNonces: new Set(s.burnedPresenterNonces),
    burnedExecutionNonces: new Set(s.burnedExecutionNonces),
    adminNonces: new Set(s.adminNonces),
    burnedCertNonces: new Set(s.burnedCertNonces),
    burnedApprovalNonces: new Set(s.burnedApprovalNonces),
    revokedEnvelopeHashes: new Set(s.revokedEnvelopeHashes),
    revokedAgents: new Map(s.revokedAgents),
    revokedCapabilities: new Set(s.revokedCapabilities),
    knownRecipients: new Set(s.knownRecipients),
    autoAllowTimes: [...s.autoAllowTimes], refusalTimes: [...s.refusalTimes],
    resetTimes: [...(s.resetTimes ?? [])],
    newRecipientEvents: structuredClone(s.newRecipientEvents),
    amountBaseline: new Map(s.amountBaseline.map(([k, v]) => [k, [...v]])),
    spendEvents: structuredClone(s.spendEvents),
    children: structuredClone(s.children),
    prunedReceiptCount: s.prunedReceiptCount ?? 0,
    prunedHeadHash: s.prunedHeadHash ?? "0".repeat(64),
    prunedTotalDebitMilli: s.prunedTotalDebitMilli ?? 0,
    prunedBudgetAvailableMilli: s.prunedBudgetAvailableMilli ?? null,
    prunedAt: s.prunedAt ?? null,
    prunedRefillRemainderMilli: s.prunedRefillRemainderMilli ?? 0,
  };
}
function checkNextCounter(stored: StoredAutonomousState | null,
  next: StoredAutonomousState | null): void {
  if (next === null) return;
  if (!Number.isSafeInteger(next.counter) || next.counter < 1 ||
      next.state?.counter !== next.counter)
    throw new AutonomousError("autonomous store commit refused: counter/state mismatch");
  if (stored !== null && next.counter <= stored.counter)
    throw new AutonomousError(
      `autonomous store commit refused: counter ${next.counter} does not exceed stored ${stored.counter} (rollback/fork)`);
}
export class InMemoryAutonomousStore implements AutonomousStateStore {
  readonly label = "in-memory autonomous ledger store (single-process unless this instance is shared across gateways)";
  #states = new Map<string, StoredAutonomousState>();
  #inTransact = false;
  transact<T>(key: string, fn: (stored: StoredAutonomousState | null) =>
    { result: T; next: StoredAutonomousState | null }): T {
    if (this.#inTransact)
      throw new AutonomousError("autonomous store transact re-entered (executor/host callback must not re-enter the gateway)");
    this.#inTransact = true;
    try {
      const stored = this.#states.get(key) ?? null;
      const { result, next } = fn(stored ? structuredClone(stored) : null);
      checkNextCounter(stored, next);
      if (next !== null) this.#states.set(key, structuredClone(next));
      return result;
    } finally { this.#inTransact = false; }
  }
  snapshot(key: string): StoredAutonomousState | null {
    const s = this.#states.get(key);
    return s ? structuredClone(s) : null;
  }
}
export interface FileAutonomousStoreOptions {
  stateKey?: KeyPair; statePublicKeyHex?: string;
  lockTimeoutMs?: number; staleLockMs?: number;
}
interface AutoStateFile {
  v: 1; partitions: Record<string, StoredAutonomousState>;
  signerPublicKeyHex?: string; signatureHex?: string;
}
export class FileAutonomousStore implements AutonomousStateStore {
  readonly label: string;
  #path: string; #stateKey?: KeyPair; #statePublicKeyHex?: string;
  #lockTimeoutMs: number; #staleLockMs: number;
  constructor(path: string, optsIn: FileAutonomousStoreOptions = {}) {
    this.#path = path;
    mkdirSync(dirname(path), { recursive: true });
    let opts: FileAutonomousStoreOptions;
    try {
      const { stateKey, ...rest } = optsIn;
      opts = { ...snapshotFreeze(rest), ...(stateKey ? { stateKey: cloneKeyPair(stateKey) } : {}) };
    } catch (e) { throw new AutonomousError(`FileAutonomousStore opts malformed: ${errorText(e)}`); }
    if (opts.stateKey) {
      const problem = keyMaterialProblem(opts.stateKey, opts.statePublicKeyHex);
      if (problem) throw new AutonomousError(`FileAutonomousStore stateKey invalid: ${problem}`);
      this.#stateKey = opts.stateKey;
      this.#statePublicKeyHex = opts.stateKey.publicKeyHex;
    } else if (opts.statePublicKeyHex !== undefined) {
      if (!isHex64(opts.statePublicKeyHex))
        throw new AutonomousError("FileAutonomousStore statePublicKeyHex must be hex64");
      this.#statePublicKeyHex = opts.statePublicKeyHex;
    }
    this.#lockTimeoutMs = opts.lockTimeoutMs ?? 10_000;
    this.#staleLockMs = opts.staleLockMs ?? 5_000;
    this.label = this.#statePublicKeyHex
      ? "file-backed autonomous ledger store (signed state, lock-file serialized; yard proof)"
      : "file-backed autonomous ledger store (UNSIGNED state: host file trust; lock-file serialized; yard proof)";
  }
  #acquireLock(): { fd: number; token: string } {
    const lockPath = `${this.#path}.lock`;
    const deadline = Date.now() + this.#lockTimeoutMs;
    const token = `${process.pid}:${randomUUID()}`;
    for (;;) {
      try {
        const fd = openSync(lockPath, "wx");
        writeFileSync(fd, token);
        return { fd, token };
      } catch {
        // Round 3 stale-lock fence: a lock whose owner pid is ALIVE is
        // never stolen, however old its mtime — a slow transaction
        // (executor-adjacent work, GC pause, loaded host) must not be
        // raced by a stealer that then double-commits. Contention
        // past lockTimeoutMs fails closed. A lock whose owner pid is
        // dead (crashed holder) is stolen immediately. An unparseable
        // lock token falls back to stale-age stealing. Pid reuse can
        // make a dead holder look alive: that only delays recovery to
        // the timeout (fail closed), never corrupts.
        try {
          const st = statSync(lockPath);
          let holder = "";
          try { holder = readFileSync(lockPath, "utf8"); } catch { holder = ""; }
          const pid = Number(holder.split(":")[0]);
          let steal = false;
          if (Number.isSafeInteger(pid) && pid > 0 && pid !== process.pid) {
            try { process.kill(pid, 0); }
            catch (e) {
              if ((e as { code?: string }).code === "ESRCH") steal = true;
              // EPERM etc: owner exists but unsignalable -> alive.
            }
          } else if (!Number.isSafeInteger(pid) || pid <= 0) {
            steal = Date.now() - st.mtimeMs > this.#staleLockMs;
          }
          if (steal) {
            const again = statSync(lockPath);
            let holderAgain = "";
            try { holderAgain = readFileSync(lockPath, "utf8"); } catch { holderAgain = ""; }
            if (again.ino === st.ino && again.mtimeMs === st.mtimeMs &&
                holderAgain === holder) {
              try { unlinkSync(lockPath); } catch { /* raced */ }
              continue;
            }
          }
        } catch { continue; }
        if (Date.now() > deadline)
          throw new AutonomousError(
            "FileAutonomousStore: lock timeout (contention; fail closed, no commit attempted)");
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
  }
  #releaseLock(lock: { fd: number; token: string }): void {
    try { closeSync(lock.fd); } catch { /* already closed */ }
    try {
      if (readFileSync(`${this.#path}.lock`, "utf8") === lock.token)
        unlinkSync(`${this.#path}.lock`);
    } catch { /* already gone or replaced */ }
  }
  #rawStateFile(): string | null {
    try { return readFileSync(this.#path, "utf8"); } catch { return null; }
  }
  #loadAll(): Record<string, StoredAutonomousState> {
    if (!existsSync(this.#path)) return {};
    const raw = readFileSync(this.#path, "utf8");
    if (!raw.trim())
      throw new AutonomousError("FileAutonomousStore: state file empty (truncated state refused; fail closed)");
    let parsed: unknown;
    try { parsed = parseStrictJson(raw); }
    catch { throw new AutonomousError("FileAutonomousStore: state file is corrupt JSON (fail closed)"); }
    const env = parsed as AutoStateFile;
    if (!env || typeof env !== "object" || Array.isArray(env) || env.v !== 1 ||
        typeof env.partitions !== "object" || env.partitions === null ||
        Array.isArray(env.partitions))
      throw new AutonomousError("FileAutonomousStore: state file shape refused (fail closed)");
    // Strict envelope schema (phone audit): unknown fields are
    // unauthenticated (signature covers only {v, partitions}).
    const envStrict = strictKeys(env,
      ["v","partitions","signerPublicKeyHex","signatureHex"],
      "FileAutonomousStore state envelope");
    if (envStrict) throw new AutonomousError(`FileAutonomousStore: ${envStrict} (fail closed)`);
    const hasSigner = env.signerPublicKeyHex !== undefined;
    const hasSig = env.signatureHex !== undefined;
    if (hasSigner !== hasSig)
      throw new AutonomousError("FileAutonomousStore: half-signed state envelope refused (fail closed)");
    if (hasSigner && (!isHex64(env.signerPublicKeyHex) || !isHex128(env.signatureHex)))
      throw new AutonomousError("FileAutonomousStore: state envelope signerPublicKeyHex must be hex64 and signatureHex must be hex128");
    // Unsigned/legacy partition shape: each entry must be a strict
    // {v:1, counter, state} record with counter bound to state.counter,
    // even when no signature can be checked (host-trust mode). Deep
    // ledger validation still runs in deserializeLedger at gateway sync.
    for (const [key, entry] of Object.entries(env.partitions)) {
      const entryStrict = strictKeys(entry, ["v","counter","state"],
        "FileAutonomousStore partition");
      const e = entry as StoredAutonomousState;
      if (entryStrict || e.v !== 1 || !Number.isSafeInteger(e.counter) ||
          e.counter < 0 || !e.state || typeof e.state !== "object" ||
          Array.isArray(e.state) || e.state.counter !== e.counter)
        throw new AutonomousError(
          `FileAutonomousStore: stored partition ${key.slice(0, 8)} shape refused (fail closed)`);
    }
    if (this.#statePublicKeyHex) {
      if (env.signerPublicKeyHex !== this.#statePublicKeyHex || !isHex128(env.signatureHex) ||
          !verifyDoc(this.#statePublicKeyHex, AUTO_DOMAINS.storeState,
            { v: 1, partitions: env.partitions }, env.signatureHex))
        throw new AutonomousError("FileAutonomousStore: state signature does not verify (tampered state refused)");
    }
    return env.partitions;
  }
  #saveAll(all: Record<string, StoredAutonomousState>, lock: { fd: number; token: string },
    loadedRaw: string | null): void {
    let held = "";
    try { held = readFileSync(`${this.#path}.lock`, "utf8"); } catch { held = ""; }
    if (held !== lock.token)
      throw new AutonomousError("FileAutonomousStore: lock lost mid-transaction; commit aborted (rollback)");
    // Round 3 lost-update fence: if the state file changed since this
    // transaction loaded it (lock stolen, external writer, copied-file
    // fork merged back), committing would roll back the other writer's
    // burns/debits. Abort instead: fail closed, never overwrite.
    if (this.#rawStateFile() !== loadedRaw)
      throw new AutonomousError(
        "FileAutonomousStore: state file changed mid-transaction (concurrent commit); commit aborted, no rollback of the other writer");
    let envelope: AutoStateFile;
    if (this.#stateKey) {
      envelope = { v: 1, partitions: all, signerPublicKeyHex: this.#stateKey.publicKeyHex,
        signatureHex: signDoc(this.#stateKey, AUTO_DOMAINS.storeState, { v: 1, partitions: all }) };
    } else if (this.#statePublicKeyHex) {
      throw new AutonomousError("FileAutonomousStore: verify-only pin cannot write signed state (stateKey required)");
    } else {
      envelope = { v: 1, partitions: all };
    }
    const tmp = `${this.#path}.tmp-${process.pid}-${randomUUID()}`;
    const body = JSON.stringify(envelope);
    // fsync tmp bytes before rename + directory after (phone audit):
    // rename alone does not survive power loss.
    writeTmpFileFsync(tmp, body);
    // Re-check lock ownership + loadedRaw CAS immediately before the
    // atomic rename to shrink the check-then-rename race window.
    let heldNow = "";
    try { heldNow = readFileSync(`${this.#path}.lock`, "utf8"); } catch { heldNow = ""; }
    if (heldNow !== lock.token || this.#rawStateFile() !== loadedRaw) {
      try { unlinkSync(tmp); } catch { /* best effort */ }
      throw new AutonomousError("FileAutonomousStore: lock lost or state changed before commit rename; commit aborted");
    }
    renameSync(tmp, this.#path);
    fsyncParentDir(this.#path);
    // Post-rename verify: if another writer renamed over us in the
    // remaining race window, our commit is NOT durable. Throw so the
    // caller fails closed (no execution token is handed out on a lost
    // commit); the loser's in-memory ledger then fork-detects against
    // the store on next sync and refuses until restarted.
    if (this.#rawStateFile() !== body)
      throw new AutonomousError(
        "FileAutonomousStore: commit overwritten by a concurrent writer (lock race lost); fail closed, restart this gateway");
  }
  transact<T>(key: string, fn: (stored: StoredAutonomousState | null) =>
    { result: T; next: StoredAutonomousState | null }): T {
    const lock = this.#acquireLock();
    try {
      const loadedRaw = this.#rawStateFile();
      const all = this.#loadAll();
      const stored = all[key] ?? null;
      const { result, next } = fn(stored ? structuredClone(stored) : null);
      checkNextCounter(stored, next);
      if (next !== null) {
        all[key] = next;
        this.#saveAll(all, lock, loadedRaw);
      }
      return result;
    } finally { this.#releaseLock(lock); }
  }
  snapshot(key: string): StoredAutonomousState | null {
    const s = this.#loadAll()[key];
    return s ? structuredClone(s) : null;
  }
}

export type AutoVerdict = "allow" | "refuse" | "escalate" | "halt_unknown";
export interface AutoResult {
  verdict: AutoVerdict; tier: RiskTier; reason: string; reasonCode: string;
  /** True when allowed by autonomous budget (no per-action human). */
  auto: boolean; debitMilli: number; budgetAvailableMilli: number;
  snapshotHash: string | null; receipt: AutoReceipt;
  executionToken?: Signed<ExecutionTokenDoc>;
  gateResult?: GateResult;
  escalation?: { approvers: string[]; tier: RiskTier; reason: string; reasonCode: string };
}
export interface SimulateItem {
  proposal: Proposal; at?: number;
  /** Round 2: when presented material is supplied, the gate verdict is
   * projected purely (capability chain/covers, tier derivation, forbids,
   * policy caps, evidence, cert/token presence and binding, replay and
   * combined-cap accounting) without burning anything. Without it, only
   * the autonomous layer is projected and gateNotSimulated stays true. */
  presented?: Presented;
}
export interface SimulateResult {
  results: { verdict: AutoVerdict; tier: RiskTier; reasonCode: string; reason: string;
    debitMilli: number; projectedAvailableMilli: number;
    gateVerdictProjected: AutoVerdict | "not_simulated";
    gateTierProjected: RiskTier | null;
    /** Exact remaining divergence for this item, or null when the
     * projection is claimed exact for the modelled checks. */
    divergence: string | null }[];
  projectedAvailableMilli: number; projectedHalted: boolean; projectedHaltReason: string | null;
  /** First index projected to escalate on budget exhaustion, or null. */
  budgetExhaustionIndex: number | null;
  /** True when at least one item had no presented material, so its gate
   * verdict was not simulated and a projected allow can still be
   * gate-refused for real. */
  gateNotSimulated: boolean;
  stateHashBefore: string; stateHashAfter: string;
}
export interface GatewayOptions {
  now?: () => number;
  checkerKey: KeyPair;
  /** Mock executor. Held privately by the gateway; the only way to reach
   * it is execute() with a valid single-use execution token. */
  executor?: (snapshot: Proposal) => unknown;
  /** Round 2 persistence. Without a store the ledger is in-memory only
   * (Round 1 fence: restart refills budget, drops halt/revocations, and
   * the host must singleton the gateway). With a store, restart reloads
   * budget/halt/revocations/burns and two gateways on the same store
   * share one ledger (never double budget). */
  store?: AutonomousStateStore;
  /** Store partition key. Default: `auto:<agentId>`. */
  storeKey?: string;
  /** Refuse construction if the stored counter is below this pin
   * (whole-file rollback detection; pin must live outside the store). */
  storeCounterPin?: number;
  /** Widening ack for successor-envelope inheritance at construction
   * (higher epoch adopting a stored ledger), when the successor widens. */
  envelopeWideningAck?: Signed<AutonomousWideningAckDoc>;
  /** Reverse-audit pass 2: policy widening ack for bare-constructor
   * successor inheritance when the successor POLICY widens over the
   * stored root policy doc. Without it, widened policy rotation over
   * an existing ledger is refused in the constructor. */
  policyWideningAck?: Signed<WideningAckDoc>;
}
interface ExecutorHolder {
  fn: (snapshot: Proposal) => unknown;
  executions: { snapshotHash: string; callId: string; at: number }[];
}
/** Checkpoint a pruned receipt log chains from (Round 3). Produced by
 * pruneReceiptsBelowAnchor; consumed by verifyAutonomousReceipts /
 * verifyAnchorPin so a pruned log still verifies from the pin. */
export interface ReceiptCheckpoint {
  receiptCount: number; headHash: string; totalDebitMilli: number;
  budgetAvailableMilli: number | null; at: number | null;
  refillRemainderMilli: number;
}
const LEDGER_TOKEN = Symbol("autonomous-ledger");

/** Reverse-audit pass 1: presented material intake. Top-level undefined
 * fields are dropped (JS callers), but a presented container that cannot
 * snapshot (circular, accessor, oversized) is REFUSED, never silently
 * replaced with {} — Round 3 dropped an invalid approval token that way
 * and auto-allowed a read under allowReadWithoutCapability. */
function snapshotPresented(input: unknown):
  { presented: Presented; problem: null } | { presented: null; problem: string } {
  if (input === undefined) return { presented: {}, problem: null };
  if (!input || typeof input !== "object" || Array.isArray(input))
    return { presented: null, problem: "presented material is not an object" };
  const shallow: Record<string, unknown> = {};
  try {
    for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(input))) {
      if (d.get || d.set) return { presented: null,
        problem: `presented material has accessor field "${k}"` };
      if (d.value !== undefined) shallow[k] = d.value;
    }
    return { presented: snapshotFreeze(shallow) as Presented, problem: null };
  } catch (e) {
    return { presented: null,
      problem: `presented material malformed (${errorText(e)}); presented material is never ignored` };
  }
}

export class AutonomousGateway {
  #gate: ApprovalGate;
  #policy: CompiledPolicy;
  #envelope: CompiledEnvelope;
  #ledger: Ledger;
  #nowFn: () => number;
  #checkerKey: KeyPair;
  #executor: ExecutorHolder;
  /** Delegated child gateways resolve their entry by hash on every use,
   * so a store reload replacing the children array cannot stale the ref. */
  #childEnvelopeHash: string | null;
  #store: AutonomousStateStore | null;
  #storeKey: string;
  /** Pass 2 execution-token ledger/partition binding (see token doc). */
  #ledgerBinding: string;

  constructor(gate: ApprovalGate, envelope: CompiledEnvelope, opts: GatewayOptions,
    internal?: { token: symbol; ledger: Ledger; executor: ExecutorHolder;
      childEnvelopeHash: string; store: AutonomousStateStore | null; storeKey: string;
      ledgerBinding: string }) {
    if (!gate || gate.unsignedTestOnly)
      throw new AutonomousError("autonomous gateway refuses an unsigned TEST_ONLY replay gate");
    this.#gate = gate;
    this.#policy = gate.compiledPolicy;
    if (envelope.doc.policyHash !== this.#policy.policyHash)
      throw new AutonomousError("autonomous envelope policyHash does not match the gate policy");
    this.#envelope = envelope;
    const keyProblem = keyMaterialProblem(opts.checkerKey, this.#policy.doc.checkerPublicKeyHex);
    if (keyProblem) throw new AutonomousError(`checker key refused: ${keyProblem}`);
    this.#checkerKey = opts.checkerKey;
    this.#nowFn = opts.now ?? Date.now;
    if (internal?.token === LEDGER_TOKEN) {
      this.#ledger = internal.ledger;
      this.#executor = internal.executor;
      this.#childEnvelopeHash = internal.childEnvelopeHash;
      this.#store = internal.store;
      this.#storeKey = internal.storeKey;
      this.#ledgerBinding = internal.ledgerBinding;
    } else {
      this.#ledger = newLedger(envelope, structuredClone(this.#policy.doc));
      const holder: ExecutorHolder = {
        fn: opts.executor ?? ((snapshot) => ({ executed: true, snapshotHash: executorSnapshotHash(snapshot) })),
        executions: [],
      };
      this.#executor = holder;
      this.#childEnvelopeHash = null;
      this.#store = opts.store ?? null;
      this.#storeKey = opts.storeKey ?? `auto:${envelope.doc.agentId}`;
      this.#ledgerBinding = hashJson({ autonomousLedgerId: this.#ledger.ledgerId });
      if (this.#store) this.#initFromStore(opts);
      // Pass 3: bind tokens to the persisted ledger identity, not the
      // partition key string (twin stores sharing a key are distinct
      // partitions and must not execute each other's tokens).
      this.#ledgerBinding = hashJson({ autonomousLedgerId: this.#ledger.ledgerId });
    }
  }

  #child(): ChildEntry | null {
    if (this.#childEnvelopeHash === null) return null;
    return this.#ledger.children.find((c) => c.envelopeHash === this.#childEnvelopeHash) ?? null;
  }
  get isChildGateway(): boolean { return this.#childEnvelopeHash !== null; }
  /** Monotonic ledger commit counter (persistence/rollback pin). */
  get ledgerCounter(): number { this.#syncRead(); return this.#ledger.counter; }

  /* ---- Round 2 store sync/commit ---- */
  #initFromStore(opts: GatewayOptions): void {
    const store = this.#store!;
    store.transact(this.#storeKey, (stored) => {
      if (opts.storeCounterPin !== undefined &&
          (stored === null || stored.counter < opts.storeCounterPin))
        throw new AutonomousError(
          `autonomous store counter ${stored?.counter ?? "none"} is below the pinned counter ${opts.storeCounterPin} (store rollback refused)`);
      if (stored === null) {
        this.#ledger.counter = 1;
        return { result: undefined,
          next: { v: 1 as const, counter: 1, state: serializeLedger(this.#ledger) } };
      }
      if (stored.state?.counter !== stored.counter)
        throw new AutonomousError("stored autonomous ledger refused: counter/state mismatch");
      const loaded = deserializeLedger(stored.state);
      if (loaded.rootEnvelopeHash === this.#envelope.envelopeHash &&
          loaded.rootPolicyHash === this.#policy.policyHash &&
          loaded.rootAgentId === this.#envelope.doc.agentId) {
        // Restart / second gateway: adopt exactly. No refill, halt and
        // revocations and burns survive.
        Object.assign(this.#ledger, loaded);
        if (!this.#ledger.rootPolicyDoc || stored.state.ledgerId === undefined) {
          // Pre-pass-2 ledger: backfill the hash-bound root policy doc
          // (same policy hash proven above) so future rotation can diff.
          // Pre-pass-3 ledger: persist the generated ledgerId so token
          // binding is stable across restarts from here on.
          this.#ledger.rootPolicyDoc = structuredClone(this.#policy.doc);
          this.#ledger.counter = stored.counter + 1;
          return { result: undefined, next: { v: 1 as const,
            counter: this.#ledger.counter, state: serializeLedger(this.#ledger) } };
        }
        return { result: undefined, next: null };
      }
      // Successor inheritance: higher-epoch envelope (same agent, policy
      // may have rotated) adopts the stored ledger instead of refilling.
      if (loaded.rootAgentId === this.#envelope.doc.agentId &&
          this.#envelope.doc.epoch > loaded.rootEpoch) {
        // Reverse-audit pass 1: an expired/not-yet-valid successor must
        // not inherit (it un-revokes the root agent). A stale pre-signed
        // envelope replayed after revocation is refused here and in
        // installEnvelope.
        const rawNow = this.#rawNow();
        const hw = loaded.highWaterMs;
        const logicalNow = Number.isSafeInteger(rawNow) &&
            !(hw > 0 && rawNow > hw + this.#envelope.doc.maxClockSkewMs)
          ? Math.max(rawNow, hw) : hw;
        if (logicalNow < this.#envelope.doc.issuedAt ||
            logicalNow > this.#envelope.doc.expiresAt)
          throw new AutonomousError(
            "successor envelope is expired/not yet valid at logical time; inheritance refused (stale successor cannot un-revoke)");
        // Reverse-audit pass 2: bare-constructor policy rotation is
        // diffed in code against the persisted root policy doc. A
        // widened successor policy over this ledger needs the issuer
        // policy widening ack; a fork (no supersedes) is refused.
        if (loaded.rootPolicyHash !== this.#policy.policyHash) {
          if (!loaded.rootPolicyDoc)
            throw new AutonomousError(
              "successor policy rotation refused: stored ledger predates root-policy persistence and the old policy cannot be diffed (restart once under the old policy to backfill, or use the governed compile path on a fresh ledger)");
          if (this.#policy.doc.supersedesHash !== undefined &&
              this.#policy.doc.supersedesHash !== loaded.rootPolicyHash)
            throw new AutonomousError(
              "successor policy supersedesHash does not name the stored root policy (fork policy rotation refused)");
          const policyDiff = diffPolicy(loaded.rootPolicyDoc, this.#policy.doc);
          if (policyDiff.widening.length > 0) {
            if (!opts.policyWideningAck)
              throw new AutonomousError(
                `successor policy widens authority over the stored ledger without signed acknowledgement: ${policyDiff.widening.join("; ")} (bare-constructor rotation is diffed in code; pass policyWideningAck or use compileAutonomousPolicyUpdate)`);
            const ackProblem = policyWideningAckProblem(opts.policyWideningAck, {
              issuer: this.#policy.doc.issuer,
              issuerPublicKeyHex: this.#policy.issuerPublicKeyHex,
              oldPolicyHash: loaded.rootPolicyHash,
              newPolicyHash: this.#policy.policyHash,
              widening: policyDiff.widening,
              oldIssuedAt: loaded.rootPolicyDoc.issuedAt,
              newIssuedAt: this.#policy.doc.issuedAt,
              approvalMaxAgeMs: this.#policy.doc.approvalMaxAgeMs });
            if (ackProblem)
              throw new AutonomousError(`successor policy widening ack refused: ${ackProblem}`);
          }
        }
        const diff = diffAutonomousEnvelope(loaded.rootEnvelopeDoc, this.#envelope.doc);
        if (diff.widening.length > 0) {
          if (!opts.envelopeWideningAck)
            throw new AutonomousError(
              `successor envelope widens authority over the stored ledger without signed acknowledgement: ${diff.widening.join("; ")}`);
          const problem = wideningAckProblem(opts.envelopeWideningAck, {
            issuer: this.#policy.doc.issuer,
            issuerPublicKeyHex: this.#policy.issuerPublicKeyHex,
            oldPolicyHash: loaded.rootPolicyHash, newPolicyHash: this.#policy.policyHash,
            oldEnvelopeHash: loaded.rootEnvelopeHash,
            newEnvelopeHash: this.#envelope.envelopeHash, widening: diff.widening });
          if (problem) throw new AutonomousError(`successor widening ack refused: ${problem}`);
        }
        if (this.#envelope.doc.budget.capacityMilli < loaded.reservedMilli)
          throw new AutonomousError(
            "successor envelope capacity is below live child reservations; inheritance refused (revoke/expire children first)");
        Object.assign(this.#ledger, loaded);
        const oldHash = loaded.rootEnvelopeHash;
        this.#ledger.rootPolicyHash = this.#policy.policyHash;
        this.#ledger.rootEnvelopeHash = this.#envelope.envelopeHash;
        this.#ledger.rootEpoch = this.#envelope.doc.epoch;
        this.#ledger.rootEnvelopeDoc = this.#envelope.doc;
        this.#ledger.rootPolicyDoc = structuredClone(this.#policy.doc);
        this.#ledger.availableMilli = Math.min(this.#ledger.availableMilli,
          this.#envelope.doc.budget.capacityMilli);
        for (const [agentId, epoch] of [...this.#ledger.revokedAgents])
          if (epoch < this.#envelope.doc.epoch && agentId === this.#envelope.doc.agentId)
            this.#ledger.revokedAgents.delete(agentId);
        this.#ledger.counter = stored.counter + 1;
        this.#appendReceipt({ kind: "envelope_install",
          at: this.#effectiveNow(false), agentId: this.#envelope.doc.agentId,
          callId: null, verdict: "install", tier: 4,
          reasonCode: "successor_inheritance",
          payloadHash: hashJson({ oldHash, newHash: this.#envelope.envelopeHash }),
          snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
        return { result: undefined, next: { v: 1 as const,
          counter: this.#ledger.counter, state: serializeLedger(this.#ledger) } };
      }
      throw new AutonomousError(
        "autonomous store partition is bound to a different envelope/agent/epoch " +
        `(stored epoch ${loaded.rootEpoch}, this epoch ${this.#envelope.doc.epoch}); ` +
        "refusing to start fresh over existing authority state (fail closed)");
    });
  }
  #syncFromStored(stored: StoredAutonomousState | null): void {
    if (stored === null) {
      if (this.#ledger.counter > 0)
        throw new AutonomousError(
          "autonomous store partition vanished after commits (deletion/rollback); fail closed");
      return;
    }
    if (stored.state?.counter !== stored.counter)
      throw new AutonomousError("stored autonomous ledger refused: counter/state mismatch");
    if (stored.counter < this.#ledger.counter)
      throw new AutonomousError(
        `autonomous store rollback detected: stored counter ${stored.counter} < seen counter ${this.#ledger.counter}; fail closed`);
    if (stored.counter === this.#ledger.counter) {
      if (hashJson(stored.state) !== hashJson(serializeLedger(this.#ledger)))
        throw new AutonomousError(
          "autonomous store fork detected: same counter, different ledger state; fail closed");
      return;
    }
    const loaded = deserializeLedger(stored.state);
    if (loaded.ledgerId !== this.#ledger.ledgerId)
      throw new AutonomousError(
        "autonomous ledger identity moved (partition replaced or pre-pass-3 ledger not yet backfilled by a root restart); fail closed");
    const expectedRoot = this.#childEnvelopeHash === null
      ? this.#envelope.envelopeHash
      : (this.#envelope.ancestorEnvelopeHashes?.[0] ?? null);
    if (loaded.rootEnvelopeHash !== expectedRoot)
      throw new AutonomousError(
        "autonomous ledger root envelope moved (successor installed by another gateway); " +
        "this gateway is stale and refuses to operate under the old envelope (fail closed)");
    Object.assign(this.#ledger, loaded);
  }
  #syncRead(): void {
    if (this.#store) this.#syncFromStored(this.#store.snapshot(this.#storeKey));
  }
  /** Run a mutating operation inside one store transaction: reload if
   * another gateway committed, advance the monotonic counter, commit
   * even when the operation throws (burns/halts are fail-closed state). */
  #withStore<T>(fn: () => T): T {
    if (!this.#store) {
      this.#ledger.counter++;
      return fn();
    }
    let result: T | undefined;
    let error: unknown;
    let threw = false;
    this.#store.transact(this.#storeKey, (stored) => {
      this.#syncFromStored(stored);
      this.#ledger.counter = Math.max(this.#ledger.counter, stored?.counter ?? 0) + 1;
      try { result = fn(); } catch (e) { threw = true; error = e; }
      return { result: undefined, next: { v: 1 as const,
        counter: this.#ledger.counter, state: serializeLedger(this.#ledger) } };
    });
    if (threw) throw error;
    return result as T;
  }

  get envelope(): CompiledEnvelope { return this.#envelope; }
  get halted(): boolean {
    this.#syncRead();
    const halt = this.#ledger.halt;
    if (!halt) return false;
    if (halt.autoResumeAt !== undefined && this.#effectiveNow(false) >= halt.autoResumeAt)
      return false;
    return true;
  }
  get haltReason(): string | null { this.#syncRead(); return this.#ledger.halt?.reason ?? null; }
  /** Retained receipts (after any anchor-bound pruning). Seq numbers
   * continue from receiptCheckpoint.receiptCount. */
  get receipts(): AutoReceipt[] {
    this.#syncRead();
    // Deep-frozen clones (not shallow {...r} copies): nested fields
    // cannot be mutated through the returned receipts, and freezing
    // never touches the live ledger objects.
    return Object.freeze(this.#ledger.receipts.map(
      (r) => deepFreeze(structuredClone(r)))) as AutoReceipt[];
  }
  /** Pruning checkpoint the retained receipts chain from. */
  get receiptCheckpoint(): ReceiptCheckpoint {
    this.#syncRead();
    const l = this.#ledger;
    return { receiptCount: l.prunedReceiptCount, headHash: l.prunedHeadHash,
      totalDebitMilli: l.prunedTotalDebitMilli,
      budgetAvailableMilli: l.prunedBudgetAvailableMilli,
      at: l.prunedAt, refillRemainderMilli: l.prunedRefillRemainderMilli };
  }
  get totalReceiptCount(): number {
    this.#syncRead();
    return this.#ledger.prunedReceiptCount + this.#ledger.receipts.length;
  }
  /** Read-only proof of what the mock executor actually ran. The executor
   * function itself is never exposed. */
  executions(): { snapshotHash: string; callId: string; at: number }[] {
    return this.#executor.executions.map((e) => ({ ...e }));
  }
  budgetState(): { availableMilli: number; reservedMilli: number; capacityMilli: number;
    halted: boolean; epoch: number; childShareRemainingMilli: number | null;
    ledgerCounter: number } {
    this.#syncRead();
    const now = this.#effectiveNow(false);
    return {
      availableMilli: this.#availableAt(now), reservedMilli: this.#ledger.reservedMilli,
      capacityMilli: this.#envelope.doc.budget.capacityMilli,
      halted: this.halted, epoch: this.#envelope.doc.epoch,
      childShareRemainingMilli: this.#child()?.shareRemainingMilli ?? null,
      ledgerCounter: this.#ledger.counter,
    };
  }
  /** Hash of the full autonomous ledger state. Simulation must not change it. */
  stateHash(): string {
    this.#syncRead();
    const l = this.#ledger;
    return hashJson({
      ledgerId: l.ledgerId,
      rootEnvelopeHash: l.rootEnvelopeHash, counter: l.counter,
      availableMilli: l.availableMilli, reservedMilli: l.reservedMilli,
      refillRemainder: l.refillRemainder, lastRefillAt: l.lastRefillAt,
      highWaterMs: l.highWaterMs, halt: l.halt,
      receiptCount: l.prunedReceiptCount + l.receipts.length,
      prunedReceiptCount: l.prunedReceiptCount, prunedHeadHash: l.prunedHeadHash,
      headHash: l.receipts.length ? l.receipts[l.receipts.length - 1].receiptHash : l.prunedHeadHash,
      burnedCalls: [...l.burnedCalls].sort(),
      burnedExecutionNonces: [...l.burnedExecutionNonces].sort(),
      burnedCertNonces: [...l.burnedCertNonces].sort(),
      burnedApprovalNonces: [...l.burnedApprovalNonces].sort(),
      revokedEnvelopeHashes: [...l.revokedEnvelopeHashes].sort(),
      revokedAgents: [...l.revokedAgents.entries()].sort(),
      revokedCapabilities: [...l.revokedCapabilities].sort(),
      knownRecipients: [...l.knownRecipients].sort(),
      autoAllowTimes: l.autoAllowTimes, refusalTimes: l.refusalTimes,
      resetTimes: l.resetTimes,
      newRecipientEvents: l.newRecipientEvents,
      spendEvents: l.spendEvents,
      children: l.children.map((c) => ({ ...c })),
      envelopeHash: this.#envelope.envelopeHash,
    });
  }

  /* ---- clock: monotonic high-water, rollback never refills ---- */
  #rawNow(): number {
    try {
      const v: unknown = this.#nowFn();
      return typeof v === "number" && Number.isSafeInteger(v) ? v : NaN;
    } catch { return NaN; }
  }
  /** Effective logical time. With advance=true the high-water mark moves
   * (decision path); a raw clock beyond highWater + maxClockSkewMs is a
   * future-poisoning halt signal and does NOT advance the mark. */
  #effectiveNow(advance: boolean): number {
    const raw = this.#rawNow();
    const hw = this.#ledger.highWaterMs;
    if (!Number.isSafeInteger(raw)) return hw;
    // Future-poisoned raw clock (beyond high-water + signed skew) never
    // becomes logical time: not for decisions, not for refill display,
    // not for receipt timestamps. Recovery is issuer-signed
    // recoverClock(), never silent acceptance.
    if (hw > 0 && raw > hw + this.#effectiveSkewMs()) return hw;
    const eff = Math.max(raw, hw);
    if (advance && raw > hw) this.#ledger.highWaterMs = raw;
    return eff;
  }
  /** Budget/anomaly parameters always come from the ROOT envelope doc:
   * a delegated child evaluating with its delegation-time copy must not
   * refill/debit/anomaly-check at stale (possibly weaker) parameters
   * after a root install narrows them. Ceiling/actions/expiry/agent
   * remain the child envelope's own. */
  #rootDoc(): AutonomousEnvelopeDoc { return this.#ledger.rootEnvelopeDoc; }
  /** Pass 3: a delegated child's clock-skew and token-TTL are bound by
   * the CURRENT root envelope like ceiling/actions/expiry. A successor
   * narrowing skew/TTL binds live children immediately; the child's
   * delegation-time copy must not advance logical time or mint
   * longer-lived tokens past the narrowed root bound. */
  #effectiveSkewMs(): number {
    return this.#childEnvelopeHash !== null
      ? Math.min(this.#envelope.doc.maxClockSkewMs, this.#rootDoc().maxClockSkewMs)
      : this.#envelope.doc.maxClockSkewMs;
  }
  #effectiveTokenTtlMs(): number {
    return this.#childEnvelopeHash !== null
      ? Math.min(this.#envelope.doc.executionTokenTtlMs, this.#rootDoc().executionTokenTtlMs)
      : this.#envelope.doc.executionTokenTtlMs;
  }
  #clockPoisoned(): boolean {
    const raw = this.#rawNow();
    const hw = this.#ledger.highWaterMs;
    return Number.isSafeInteger(raw) && hw > 0 && raw > hw + this.#effectiveSkewMs();
  }
  #availableAt(now: number): number {
    const l = this.#ledger;
    const b = this.#rootDoc().budget;
    if (l.lastRefillAt === 0 || now <= l.lastRefillAt) return l.availableMilli;
    const total = (now - l.lastRefillAt) * b.refillMilliPerSecond + l.refillRemainder;
    return Math.min(b.capacityMilli, l.availableMilli + Math.floor(total / 1000));
  }
  #applyRefill(now: number): void {
    const l = this.#ledger;
    const b = this.#rootDoc().budget;
    if (l.lastRefillAt === 0) { l.lastRefillAt = now; return; }
    if (now <= l.lastRefillAt) return; // rollback / same instant: no refill
    const total = (now - l.lastRefillAt) * b.refillMilliPerSecond + l.refillRemainder;
    const add = Math.floor(total / 1000);
    l.availableMilli = Math.min(b.capacityMilli, l.availableMilli + add);
    l.refillRemainder = l.availableMilli >= b.capacityMilli ? 0 : total % 1000;
    l.lastRefillAt = now;
  }
  /** Spendable by THIS gateway: parent cannot spend child reservations;
   * a child cannot spend other children's reservations or past its share. */
  #spendableMilli(): number {
    const l = this.#ledger;
    const child = this.#child();
    if (child) {
      if (child.released) return 0;
      const othersReserved = l.reservedMilli - child.shareRemainingMilli;
      return Math.min(child.shareRemainingMilli, l.availableMilli - othersReserved);
    }
    return l.availableMilli - l.reservedMilli;
  }
  /** Release expired / agent-revoked (own or ancestor) child reservations.
   * Unspent share returns to the delegating entry when it is still live
   * (grandchild expiry refunds the child, not root); otherwise it returns
   * to root unreserved. Invariant kept at every step:
   * reservedMilli == sum of live entries' shareRemainingMilli, and
   * availableMilli >= reservedMilli, so no sequence double-spends. */
  #sweepChildren(now: number): void {
    const l = this.#ledger;
    // Deepest entries first so a grandchild refund lands before its
    // parent entry is itself swept in the same pass.
    const ordered = [...l.children].sort((a, b) =>
      b.ancestorEnvelopeHashes.length - a.ancestorEnvelopeHashes.length);
    for (const child of ordered) {
      if (child.released) continue;
      const dead = now > child.expiresAt || l.revokedAgents.has(child.childAgentId) ||
        child.ancestorAgentIds.some((a) => l.revokedAgents.has(a));
      if (!dead) continue;
      const remaining = child.shareRemainingMilli;
      child.shareRemainingMilli = 0;
      child.released = true;
      const parent = child.parentEntryHash === null ? null
        : l.children.find((c) => c.envelopeHash === child.parentEntryHash);
      if (parent && !parent.released && now <= parent.expiresAt &&
          !l.revokedAgents.has(parent.childAgentId)) {
        parent.shareRemainingMilli += remaining; // reserved total unchanged
      } else {
        l.reservedMilli -= remaining;
      }
    }
  }
  /** Round 3 bounded growth: drop window-array entries that can never
   * count again. Logical time is monotonic (high-water), and every
   * window check is `t > now - window`, so entries at/below
   * now-window are dead forever. Spend events older than the longest
   * signed cap window (period/global/call) are likewise dead for
   * combined caps. Burns, known recipients, and revocations are NOT
   * pruned: replay/novelty/revocation fences are ledger-lifetime
   * (documented hard fence with numbers in README). Receipts prune
   * only below an anchor pin (pruneReceiptsBelowAnchor). */
  #pruneWindows(now: number): void {
    const l = this.#ledger;
    const a = this.#rootDoc().anomaly;
    // Pass 2 retention floor: keep at least WINDOW_RETENTION_MS of
    // history so a successor narrowing a fence by lengthening its
    // window (or a policy lengthening its period) still counts the
    // retained past. Signed windows are compile-capped at the horizon.
    const keep = (windowMs: number) => Math.max(windowMs, WINDOW_RETENTION_MS);
    l.autoAllowTimes = l.autoAllowTimes.filter((t) => t > now - keep(a.velocityWindowMs));
    l.refusalTimes = l.refusalTimes.filter((t) => t > now - keep(a.refusalWindowMs));
    l.newRecipientEvents = l.newRecipientEvents.filter((e) => e.at > now - keep(a.churnWindowMs));
    l.resetTimes = l.resetTimes.filter((t) => t > now - 3600_000);
    const globalSec = this.#policy.doc.globalPeriodSeconds ?? 0;
    l.spendEvents = l.spendEvents.filter((e) => {
      const rule = this.#policy.rulesByAction.get(e.action);
      const windowSec = Math.max(rule?.periodSeconds ?? 3600, globalSec);
      return e.at > now - Math.max(windowSec * 1000, WINDOW_RETENTION_MS);
    });
  }
  /** Clear a refusal-burst suspension whose cooldown has passed. */
  #expireHaltIfDue(now: number): void {
    const l = this.#ledger;
    if (l.halt?.autoResumeAt !== undefined && now >= l.halt.autoResumeAt) {
      l.halt = null;
      l.refusalTimes = [];
      this.#appendReceipt({ kind: "halt_reset", at: now,
        agentId: this.#envelope.doc.agentId, callId: null, verdict: "reset",
        tier: 4, reasonCode: "halt_auto_resume", payloadHash: null,
        snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
    }
  }

  #appendReceipt(input: {
    kind: AutoReceipt["kind"]; at: number; agentId: string; callId: string | null;
    verdict: string; tier: number; reasonCode: string;
    payloadHash: string | null; snapshotHash: string | null;
    debitMilli: number; gateReceiptHash: string | null; auto?: boolean;
  }): AutoReceipt {
    const l = this.#ledger;
    const unsigned = {
      v: 1 as const, seq: l.prunedReceiptCount + l.receipts.length,
      kind: input.kind, at: input.at,
      agentId: input.agentId, callId: input.callId, verdict: input.verdict,
      tier: input.tier, reasonCode: input.reasonCode,
      payloadHash: input.payloadHash, snapshotHash: input.snapshotHash,
      debitMilli: input.debitMilli, budgetAvailableMilli: l.availableMilli,
      refillRemainderMilli: l.refillRemainder, lastRefillAt: l.lastRefillAt,
      envelopeHash: this.#envelope.envelopeHash, epoch: this.#envelope.doc.epoch,
      gateReceiptHash: input.gateReceiptHash, auto: input.auto ?? false,
      prevHash: l.receipts.length ? l.receipts[l.receipts.length - 1].receiptHash
        : l.prunedHeadHash,
    };
    const receiptHash = hashJson(unsigned);
    const receipt: AutoReceipt = { ...unsigned, receiptHash,
      signatureHex: signed(this.#checkerKey, AUTO_DOMAINS.receipt,
        { ...unsigned, receiptHash }).signatureHex };
    l.receipts.push(receipt);
    return receipt;
  }
  #triggerHalt(now: number, reason: string, agentId: string,
    kind: HaltKind = "velocity"): void {
    const l = this.#ledger;
    if (l.halt) return;
    const haltId = hashJson({ halt: reason, at: now,
      head: l.receipts.length ? l.receipts[l.receipts.length - 1].receiptHash : "0".repeat(64) });
    l.halt = { haltId, reason, at: now, kind,
      ...(kind === "refusal"
        ? { autoResumeAt: now + this.#rootDoc().anomaly.refusalWindowMs } : {}) };
    this.#appendReceipt({ kind: "halt", at: now, agentId, callId: null,
      verdict: "halt_unknown", tier: 4, reasonCode: "anomaly_halt",
      payloadHash: null, snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
  }
  #recordRefusal(now: number, agentId: string): void {
    const l = this.#ledger;
    const a = this.#rootDoc().anomaly;
    l.refusalTimes.push(now);
    const inWindow = l.refusalTimes.filter((t) => t > now - a.refusalWindowMs).length;
    if (inWindow >= a.refusalMax && !l.halt)
      this.#triggerHalt(now,
        `repeated refusals: ${inWindow} in ${a.refusalWindowMs}ms (max ${a.refusalMax}); ` +
        "auto mode suspended for one refusal window (signed reset clears sooner, human path unaffected)",
        agentId, "refusal");
  }
  /** Combined period/global/call cap check against the union of gate
   * spend and engine-recorded spend for every gateway allow, deduped by
   * callKey (Round 2: Tier 2 auto spend can no longer be split past a
   * cap by a later Tier 1 or human-approved allow, and vice versa). */
  #combinedCapProblem(proposal: Proposal, amount: bigint | undefined,
    now: number, extraSpend: SpendEvent[] = []): string | null {
    const rule = this.#policy.rulesByAction.get(proposal.action);
    if (!rule) return null;
    const byCall = new Map<string, SpendEvent>();
    for (const e of [...this.#gate.spendEventsSnapshot(), ...this.#ledger.spendEvents,
      ...extraSpend])
      if (!byCall.has(e.callKey)) byCall.set(e.callKey, e);
    const combined = [...byCall.values()];
    if (rule.periodLimit !== undefined && amount !== undefined && amount > 0n &&
        windowSum(combined, proposal.action, rule.periodSeconds!, now) + amount >
          parseAmount(rule.periodLimit)!)
      return "combined gate + autonomous spend would exceed the signed period limit";
    const global = this.#policy.doc;
    if (global.globalPeriodLimit !== undefined && amount !== undefined && amount > 0n &&
        windowSum(combined, null, global.globalPeriodSeconds!, now) + amount >
          parseAmount(global.globalPeriodLimit)!)
      return "combined gate + autonomous spend would exceed the signed global period limit";
    const callCap = callCapFor(rule, amount);
    if (callCap && windowCount(combined, proposal.action, callCap.seconds, now) + 1 > callCap.limit)
      return "combined call count would exceed the signed call cap";
    return null;
  }
  /** Record every gateway allow in engine state: call/presenter/cert/
   * token burns (replay across Tier 1 <-> Tier 2 override and across a
   * gate-store restart) and the spend event combined caps rely on. */
  #recordAllow(proposal: Proposal, presented: Presented,
    amount: bigint | undefined, now: number): void {
    const l = this.#ledger;
    const callKey = `${proposal.agentId}:${proposal.callId}`;
    l.burnedCalls.add(callKey);
    if (presented.presenterProof?.doc?.nonce)
      l.burnedPresenterNonces.add(`${proposal.agentId}:${presented.presenterProof.doc.nonce}`);
    if (presented.certificate?.nonce)
      l.burnedCertNonces.add(`${proposal.agentId}:${presented.certificate.nonce}`);
    if (presented.approvalToken?.doc?.nonce)
      l.burnedApprovalNonces.add(
        `${presented.approvalToken.doc.approver}:${presented.approvalToken.doc.nonce}`);
    if (!l.spendEvents.some((e) => e.callKey === callKey))
      l.spendEvents.push({ action: proposal.action,
        amount: (amount ?? 0n).toString(), at: now, callKey });
  }

  /* ---- main decision path ---- */
  evaluate(proposalIn: unknown, presentedIn: Presented = {}): AutoResult {
    return this.#withStore(() => this.#evaluate(proposalIn, presentedIn));
  }
  #evaluate(proposalIn: unknown, presentedIn: Presented = {}): AutoResult {
    const l = this.#ledger;
    const env = this.#envelope.doc;
    let proposal: Proposal | null = null;
    let presented: Presented = {};
    try { proposal = snapshotFreeze(proposalIn) as Proposal; } catch { proposal = null; }
    const presentedSnap = snapshotPresented(presentedIn);
    presented = presentedSnap.presented ?? {};
    const presentedProblem = presentedSnap.problem;
    // Reverse-audit pass 1: a delegated child is bound by the CURRENT
    // root envelope as an upper bound. Successor narrowing (ceiling /
    // actions / expiry) binds live children immediately; reservations
    // are promises of budget share, not of superseded authority.
    const rootDocNow = this.#rootDoc();
    const isChildGw = this.#childEnvelopeHash !== null;
    const effCeiling = isChildGw
      ? Math.min(env.autoTierCeiling, rootDocNow.autoTierCeiling) : env.autoTierCeiling;
    const effExpiresAt = isChildGw
      ? Math.min(env.expiresAt, rootDocNow.expiresAt) : env.expiresAt;
    const effIssuedAt = isChildGw
      ? Math.max(env.issuedAt, rootDocNow.issuedAt) : env.issuedAt;
    const agentId = proposal && isCleanString(proposal.agentId) ? proposal.agentId : env.agentId;
    const callId = proposal && isCleanString(proposal.callId) ? proposal.callId : null;
    const payloadHash = proposal ? safeActionHash(proposal) : null;
    const snapshotHash = proposal ? safeSnapshotHash(proposal) : null;

    const finish = (verdict: AutoVerdict, tier: RiskTier, reasonCode: string, reason: string,
      extra: { auto?: boolean; debitMilli?: number; gateResult?: GateResult;
        executionToken?: Signed<ExecutionTokenDoc> } = {}): AutoResult => {
      const receipt = this.#appendReceipt({ kind: "decision", at: this.#effectiveNow(false),
        agentId, callId, verdict, tier, reasonCode, payloadHash, snapshotHash,
        debitMilli: extra.debitMilli ?? 0, auto: extra.auto ?? false,
        gateReceiptHash: extra.gateResult ? hashJson(extra.gateResult.receipt) : null });
      return { verdict, tier, reason, reasonCode, auto: extra.auto ?? false,
        debitMilli: extra.debitMilli ?? 0, budgetAvailableMilli: l.availableMilli,
        snapshotHash, receipt, gateResult: extra.gateResult,
        executionToken: extra.executionToken,
        ...(verdict === "escalate" || verdict === "halt_unknown" ? { escalation: {
          approvers: this.#policy.doc.approvers.filter((a) => !a.revoked).map((a) => a.name),
          tier, reason, reasonCode } } : {}) };
    };

    if (!proposal || !isCleanString(proposal.agentId) || !isCleanString(proposal.callId) ||
        !isCleanString(proposal.tool) || !isCleanString(proposal.action))
      return finish("halt_unknown", 4, "malformed_proposal",
        "proposal malformed; unknown halts, never auto");
    if (presentedProblem)
      return finish("refuse", 4, "presented_malformed", presentedProblem);
    if (this.#clockPoisoned())
      return finish("halt_unknown", 4, "clock_future_skew",
        "raw clock is beyond high-water + signed maxClockSkewMs; future-clock poisoning halts and does not advance logical time or refill budget");
    const now = this.#effectiveNow(true);
    this.#applyRefill(now);
    this.#sweepChildren(now);
    this.#expireHaltIfDue(now);
    this.#pruneWindows(now);

    // Round 2 seam fix: a presented-but-malformed token/certificate
    // (null, primitive, array) is PRESENTED, never ignored. Round 1
    // treated approvalToken:null as the human path (no budget debit,
    // halt/envelope checks skipped) while the gate ignored the null at
    // Tier 0/1 and allowed: free auto actions. Now it refuses here.
    const isDoc = (v: unknown): boolean =>
      !!v && typeof v === "object" && !Array.isArray(v);
    if (presented.approvalToken !== undefined && !isDoc(presented.approvalToken))
      return finish("refuse", 4, "approval_malformed_presented",
        "approval token presented but malformed (not a signed document); presented material is never ignored for autonomous mode");
    if (presented.certificate !== undefined && !isDoc(presented.certificate))
      return finish("refuse", 4, "certificate_malformed_presented",
        "certificate presented but malformed (not a document); presented material is never ignored for autonomous mode");
    const humanPath = presented.approvalToken !== undefined;

    // Revocation is checked on every action, human path included: a
    // pre-revocation approval presented after revocation is refused here
    // before the gate ever sees it.
    const capIds = (presented.capabilityChain ?? []).map((c) => c?.doc?.id).filter(Boolean) as string[];
    if (l.revokedAgents.has(proposal.agentId) ||
        (this.#envelope.ancestorAgentIds ?? []).some((a) => l.revokedAgents.has(a)))
      return finish("refuse", 4, "agent_revoked",
        "agent (or a delegation ancestor agent) is revoked by signed revocation; pre-revocation approvals are refused, and revocation cascades to the whole delegation subtree");
    // Universal engine replay fence (Round 2): a callId / presenter /
    // cert / token nonce burned by ANY gateway allow (Tier 0/1 auto,
    // Tier 2 override, human) can never allow again through any path.
    // The gate alone does not burn calls on a Tier 2 escalation, so
    // Round 1 allowed Tier2-auto then Tier1 re-execution of one callId
    // (and the reverse). Checked before the gate on every path.
    if (l.burnedCalls.has(`${proposal.agentId}:${proposal.callId}`))
      return finish("refuse", 4, "call_replay",
        "callId already allowed through this gateway; replay refused on every path");
    if (presented.presenterProof?.doc?.nonce &&
        l.burnedPresenterNonces.has(`${proposal.agentId}:${presented.presenterProof.doc.nonce}`))
      return finish("refuse", 4, "presenter_proof_replay",
        "presenter proof nonce already spent through this gateway; replay refused");
    if (presented.certificate?.nonce &&
        l.burnedCertNonces.has(`${proposal.agentId}:${presented.certificate.nonce}`))
      return finish("refuse", 4, "certificate_replay",
        "certificate nonce already spent through this gateway; replay refused");
    if (presented.approvalToken?.doc?.nonce &&
        l.burnedApprovalNonces.has(
          `${presented.approvalToken.doc.approver}:${presented.approvalToken.doc.nonce}`))
      return finish("refuse", 4, "approval_replay",
        "approval token nonce already spent through this gateway; replay refused");
    const revokedCap = capIds.find((id) => l.revokedCapabilities.has(id));
    if (revokedCap)
      return finish("refuse", 4, "capability_revoked",
        `capability ${revokedCap} is revoked by signed revocation; pre-revocation approvals are refused`);

    if (!humanPath) {
      // --- autonomous pre-checks (no gate state consumed on failure) ---
      if (proposal.agentId !== env.agentId)
        return finish("refuse", 4, "agent_mismatch",
          "proposal agent does not match the signed autonomous envelope agent");
      if (l.revokedEnvelopeHashes.has(this.#envelope.envelopeHash) ||
          (this.#envelope.ancestorEnvelopeHashes ?? [])
            .some((h) => l.revokedEnvelopeHashes.has(h)))
        return finish("refuse", 4, "envelope_revoked",
          "autonomous envelope (or a delegation ancestor envelope) is revoked; revocation cascades to the whole subtree, un-revoke requires a new issuer-signed envelope with a higher epoch");
      if (now < effIssuedAt)
        return finish("escalate", 4, "envelope_not_yet_valid", "autonomous envelope is not yet valid");
      if (now > effExpiresAt)
        return finish("escalate", 4, "envelope_expired",
          "autonomous envelope expired; a human must sign a fresh envelope (per-action human path remains available)");
      if (l.halt)
        return finish("halt_unknown", 4, "anomaly_halt",
          `autonomous mode halted (${l.halt.reason}); signed issuer/approver reset required before auto resumes`);
      if (!env.actions.includes(proposal.action) ||
          (isChildGw && !rootDocNow.actions.includes(proposal.action))) {
        const cls = classifyAutoTier(this.#policy, proposal);
        return finish("escalate", cls.tier, "action_not_in_envelope",
          `action ${proposal.action} is not in the signed autonomous envelope action set` +
          (isChildGw ? " (current root envelope bound applies to delegated children)" : ""));
      }
    }

    const recipientKey = proposal.recipient !== undefined
      ? `${proposal.agentId}:${proposal.recipient}` : null;
    const recipientNovel = recipientKey !== null && !l.knownRecipients.has(recipientKey);
    const cls = classifyAutoTier(this.#policy, proposal, { recipientNovel });

    if (!humanPath) {
      if (cls.unknown) {
        const r = finish("halt_unknown", 4, "unknown_effect_or_tool", cls.reason);
        this.#recordRefusal(now, agentId);
        return r;
      }
      if (cls.tier === 3)
        return finish("escalate", 3, "tier3_named_human",
          "Tier 3 irreversible-on-person: named human bound approval required; autonomous mode has no auto path at any budget (Article Zero)");
      if (cls.tier > effCeiling)
        return finish("escalate", cls.tier, "above_auto_ceiling",
          `Tier ${cls.tier} exceeds the signed auto-tier ceiling ${effCeiling}; named human required`);

      // Anomaly pre-checks: velocity, recipient churn, amount spike.
      const a = this.#rootDoc().anomaly;
      const velocity = l.autoAllowTimes.filter((t) => t > now - a.velocityWindowMs).length;
      if (velocity >= a.velocityMaxAutoActions) {
        this.#triggerHalt(now,
          `velocity burst: ${velocity} auto actions in ${a.velocityWindowMs}ms (max ${a.velocityMaxAutoActions})`, agentId, "velocity");
        return finish("halt_unknown", 4, "anomaly_halt",
          "velocity burst anomaly: autonomous mode halted, signed reset required");
      }
      if (recipientNovel) {
        const churn = l.newRecipientEvents.filter((e) => e.at > now - a.churnWindowMs).length;
        if (churn >= a.churnMaxNewRecipients) {
          this.#triggerHalt(now,
            `recipient churn: ${churn} new recipients in ${a.churnWindowMs}ms (max ${a.churnMaxNewRecipients})`, agentId, "churn");
          return finish("halt_unknown", 4, "anomaly_halt",
            "recipient churn anomaly: autonomous mode halted, signed reset required");
        }
      }
      const amount = proposal.amount === undefined ? undefined : parseAmount(proposal.amount) ?? undefined;
      if (amount !== undefined && amount >= parseAmount(a.spikeMinAmount)!) {
        const baseline = l.amountBaseline.get(`${proposal.agentId}:${proposal.action}`) ?? [];
        if (baseline.length >= 3) {
          const sorted = baseline.map((x) => parseAmount(x)!).sort((x, y) => (x < y ? -1 : 1));
          const median = sorted[Math.floor(sorted.length / 2)];
          if (median > 0n && amount > median * BigInt(a.spikeFactor)) {
            this.#triggerHalt(now,
              `amount spike: ${amount} vs rolling median ${median} (factor ${a.spikeFactor})`, agentId, "spike");
            return finish("halt_unknown", 4, "anomaly_halt",
              "amount spike anomaly: autonomous mode halted, signed reset required");
          }
        }
      }
      // Budget pre-check with the exact debit (predicted gate tier included).
      const predictedTier = this.#predictedTier(proposal, presented, cls, now);
      const debitTier = Math.min(Math.max(cls.tier, predictedTier), 2) as 0 | 1 | 2;
      const rootBudget = this.#rootDoc().budget;
      const debit = debitMilliFor(rootBudget, debitTier, amount, recipientNovel);
      if (debit > rootBudget.perActionDebitCapMilli)
        return finish("escalate", cls.tier, "debit_above_per_action_cap",
          `risk debit ${debit} milli-points exceeds the signed per-action debit cap ${rootBudget.perActionDebitCapMilli}; named human required`);
      if (debit > this.#spendableMilli())
        return finish("escalate", cls.tier, "budget_exhausted",
          `risk budget exhausted for auto mode: debit ${debit} > spendable ${this.#spendableMilli()} milli-points; escalate, never allow`);
    }

    // Combined-cap pre-check (Round 2): the gate caps only gate spend,
    // so without this a Tier 2 auto spend could be split past the
    // period/global/call cap by a later human-approved or Tier 1 allow
    // (gate window sum would not see the Tier 2 auto spend). Tier 2
    // auto candidates keep their escalate semantics in the override
    // check below; human and Tier 0/1 paths refuse here, before the
    // gate burns the human token/call.
    {
      const amountPre = proposal.amount === undefined
        ? undefined : parseAmount(proposal.amount) ?? undefined;
      if (humanPath || cls.tier <= 1) {
        const capProblem = this.#combinedCapProblem(proposal, amountPre, now);
        if (capProblem)
          return finish("refuse", Math.max(cls.tier, humanPath ? 2 : cls.tier) as RiskTier,
            "over_combined_cap", `${capProblem}; escalate/refuse, never allow past a signed cap`);
      }
    }

    // --- gate decides everything it always decides ---
    const gateResult = this.#gate.evaluate(proposal, presented);
    const amount = proposal.amount === undefined ? undefined : parseAmount(proposal.amount) ?? undefined;

    if (gateResult.verdict === "allow") {
      if (!humanPath && gateResult.tier >= 2) {
        // Defense in depth (reverse-audit pass 1): a Tier >=2 gate allow
        // without presented human material must never be treated as
        // human-approved with no budget debit.
        return finish("refuse", gateResult.tier, "gate_allow_without_human",
          "gate allowed Tier >=2 without a presented named-human approval token; autonomous engine refuses execution (fail closed)",
          { gateResult });
      }
      if (humanPath) {
        // Named-human approved (Tier 2/3): no auto budget debit. The
        // execution token still binds the exact snapshot, single-use.
        // Round 2: human allows do NOT teach the anomaly baselines
        // (known recipients / amount median) — Round 1 let human-path
        // actions poison both, raising the spike threshold and erasing
        // novelty/churn for later auto actions. Burns + spend are
        // recorded (replay + combined caps).
        this.#recordAllow(proposal, presented, amount, now);
        const token = this.#mintExecutionToken(proposal, gateResult.tier, false, now, presented);
        return finish("allow", gateResult.tier, "allow_human_approved",
          `allowed by named human approval through the gate (${gateResult.reasonCode}); no autonomous budget debit`,
          { gateResult, executionToken: token });
      }
      // Gate auto-allow Tier 0/1: debit the risk budget.
      const tier = Math.max(cls.tier, gateResult.tier) as 0 | 1 | 2;
      const debit = debitMilliFor(this.#rootDoc().budget, Math.min(tier, 2) as 0 | 1 | 2, amount, recipientNovel);
      if (tier > effCeiling || debit > this.#spendableMilli() ||
          debit > this.#rootDoc().budget.perActionDebitCapMilli) {
        // Gate already burned its nonces/spend (conservative direction:
        // authority consumed, nothing executed). Refuse execution.
        return finish("refuse", gateResult.tier, "budget_exhausted_post_gate",
          "gate allowed but autonomous budget/ceiling does not cover execution; execution refused (gate state already consumed, fail-closed)",
          { gateResult });
      }
      this.#debit(debit);
      this.#recordAllow(proposal, presented, amount, now);
      this.#recordAutoAllow(proposal, recipientKey, recipientNovel, now);
      const token = this.#mintExecutionToken(proposal, gateResult.tier, true, now, presented);
      return finish("allow", gateResult.tier, "allow_auto",
        `auto-allowed inside signed envelope epoch ${env.epoch} and risk budget (debit ${debit} milli-points)`,
        { auto: true, debitMilli: debit, gateResult, executionToken: token });
    }

    // Tier 2 autonomous override of a pure missing-human escalation.
    if (!humanPath && gateResult.verdict === "escalate" && gateResult.tier === 2 &&
        (gateResult.reasonCode === "approval_required" ||
         gateResult.reasonCode === "certificate_required") &&
        presented.certificate === undefined && effCeiling >= 2) {
      const problem = this.#tier2AutoProblem(proposal, presented, cls, now);
      if (problem === null) {
        const debit = debitMilliFor(this.#rootDoc().budget, 2, amount, recipientNovel);
        if (debit > this.#rootDoc().budget.perActionDebitCapMilli || debit > this.#spendableMilli())
          return finish("escalate", 2, "budget_exhausted",
            "Tier 2 auto debit exceeds budget/per-action cap; escalate to named human", { gateResult });
        this.#debit(debit);
        this.#recordAllow(proposal, presented, amount, now);
        this.#recordAutoAllow(proposal, recipientKey, recipientNovel, now);
        const token = this.#mintExecutionToken(proposal, 2, true, now, presented);
        return finish("allow", 2, "allow_auto_tier2",
          `Tier 2 auto-allowed under issuer-signed envelope epoch ${env.epoch} ceiling 2 and risk budget ` +
          `(debit ${debit} milli-points); gate escalated only for the missing per-action human token, ` +
          "which the signed envelope replaces inside budget. Tier 3 has no such path.",
          { auto: true, debitMilli: debit, gateResult, executionToken: token });
      }
      return finish("escalate", 2, "tier2_auto_not_covered", problem, { gateResult });
    }

    if (gateResult.verdict === "refuse" || gateResult.verdict === "halt_unknown") {
      const r = finish(gateResult.verdict, gateResult.tier, gateResult.reasonCode,
        gateResult.reason, { gateResult });
      if (!humanPath) this.#recordRefusal(now, agentId);
      return r;
    }
    return finish("escalate", gateResult.tier, gateResult.reasonCode, gateResult.reason, { gateResult });
  }

  #predictedTier(proposal: Proposal, presented: Presented, cls: Classification, now: number): number {
    try {
      let capability: CapabilityDoc | undefined; let covers = false;
      if (presented.capabilityChain?.length) {
        const checked = verifyCapabilityChain(presented.capabilityChain, this.#policy, now,
          this.#ledger.revokedCapabilities);
        if (checked.ok && checked.leaf) {
          capability = checked.leaf;
          const rule = this.#policy.rulesByAction.get(proposal.action);
          if (rule) {
            const amount = proposal.amount === undefined ? undefined : parseAmount(proposal.amount) ?? undefined;
            covers = capabilityCovers(capability, { action: proposal.action, tool: proposal.tool,
              effects: cls.effects, recipient: proposal.recipient, mint: proposal.mint, amount,
              ...applicability(cls.effects, proposal, rule) });
          }
        }
      }
      const reg = this.#policy.toolsByName.get(proposal.tool);
      return deriveTier({ policy: this.#policy, effects: cls.effects, action: proposal.action,
        irreversibleOnPerson: proposal.irreversibleOnPerson, reg,
        amount: proposal.amount === undefined ? undefined : parseAmount(proposal.amount) ?? undefined,
        capabilityTierCeiling: capability?.tierCeiling,
        capabilityPresent: capability !== undefined, covers });
    } catch { return cls.tier; }
  }

  /** Extra fences before a Tier 2 gate escalation becomes an auto allow.
   * The gate already checked forbids, allowlists, per-action caps,
   * capability chain validity, presenter proof, and evidence. What the
   * gate did NOT commit on escalate: spend/call accounting and replay
   * burns. Those are re-checked here against gate spend + engine Tier 2
   * auto spend combined, so repeated Tier 2 auto actions cannot split
   * past period/global/call caps. */
  #tier2AutoProblem(proposal: Proposal, presented: Presented, cls: Classification,
    now: number): string | null {
    const l = this.#ledger;
    if (cls.tier !== 2) return `classifier tier ${cls.tier} is not Tier 2; gate escalation stands`;
    // Round 3 allowance/ask-first fence: classify WHY this is Tier 2.
    // The override may only replace a missing per-action human token/
    // certificate. It must not fire when the escalation is caused by
    // allowance state the human signed into the POLICY: amount above
    // askFirstAbove without the envelope's explicit askFirstAutoGranted
    // grant, or a rule whose autoTierCeiling is 0 for money/write
    // (policy says never auto; only intrinsic Tier 2 effects —
    // external_send/data_release/permission_change, whose rules are
    // required to carry autoTierCeiling 0 — may override, and then
    // only inside envelope ceiling + capability + budget + caps).
    // Exhausted period/global/call allowance is checked below via
    // combined caps; missing evidence never reaches here (gate
    // evidence_required is not an overridable reason code).
    const rule = this.#policy.rulesByAction.get(proposal.action);
    const amount0 = proposal.amount === undefined
      ? undefined : parseAmount(proposal.amount) ?? undefined;
    const intrinsicTier2 = cls.effects.some((e) =>
      ["external_send","data_release","permission_change"].includes(e));
    if (!intrinsicTier2 && rule && rule.autoTierCeiling === 0)
      return `allowance state: policy rule ${proposal.action} autoTierCeiling is 0 (never auto); Tier 2 override refused, named human required`;
    if (amount0 !== undefined && rule?.askFirstAbove !== undefined &&
        amount0 > parseAmount(rule.askFirstAbove)! &&
        this.#envelope.doc.askFirstAutoGranted !== true)
      return `ask-first state: amount ${amount0} exceeds signed askFirstAbove ${rule.askFirstAbove} and the envelope carries no explicit askFirstAutoGranted grant; Tier 2 override refused, named human required`;
    if (amount0 !== undefined && this.#envelope.doc.askFirstAutoMaxAmount !== undefined &&
        amount0 > parseAmount(this.#envelope.doc.askFirstAutoMaxAmount)!)
      return `ask-first bound: amount ${amount0} exceeds signed askFirstAutoMaxAmount ${this.#envelope.doc.askFirstAutoMaxAmount}; Tier 2 override refused, named human required`;
    const chain = presented.capabilityChain;
    if (!chain?.length) return "Tier 2 auto requires a capability chain covering the action";
    const checked = verifyCapabilityChain(chain, this.#policy, now, l.revokedCapabilities);
    if (!checked.ok || !checked.leaf) return "capability chain does not verify for Tier 2 auto";
    const leaf = checked.leaf;
    if (leaf.holder !== proposal.agentId) return "capability leaf holder is not the presenting agent";
    if (leaf.tierCeiling < 2)
      return `capability leaf tierCeiling ${leaf.tierCeiling} does not grant Tier 2; attenuation stands, named human required`;
    const amount = proposal.amount === undefined ? undefined : parseAmount(proposal.amount) ?? undefined;
    const covers = capabilityCovers(leaf, { action: proposal.action, tool: proposal.tool,
      effects: cls.effects, recipient: proposal.recipient, mint: proposal.mint, amount,
      ...applicability(cls.effects, proposal,
        this.#policy.rulesByAction.get(proposal.action)!) });
    if (!covers) return "capability does not cover this action/recipient/amount; attenuation stands, named human required";
    const callKey = `${proposal.agentId}:${proposal.callId}`;
    if (l.burnedCalls.has(callKey)) return "callId already auto-allowed; replay refused";
    if (presented.presenterProof &&
        l.burnedPresenterNonces.has(`${proposal.agentId}:${presented.presenterProof.doc.nonce}`))
      return "presenter proof nonce already spent on a Tier 2 auto allow; replay refused";
    const capProblem = this.#combinedCapProblem(proposal, amount, now);
    if (capProblem) return `${capProblem}; escalate`;
    return null;
  }

  #debit(debitMilli: number): void {
    const l = this.#ledger;
    l.availableMilli -= debitMilli;
    if (this.#child()) {
      this.#child().shareRemainingMilli -= debitMilli;
      l.reservedMilli -= debitMilli;
    }
  }
  #recordKnown(proposal: Proposal, recipientKey: string | null, now: number,
    countVelocity: boolean): void {
    const l = this.#ledger;
    if (recipientKey && !l.knownRecipients.has(recipientKey)) {
      l.knownRecipients.add(recipientKey);
      l.newRecipientEvents.push({ key: recipientKey, at: now });
    }
    if (proposal.amount !== undefined) {
      const key = `${proposal.agentId}:${proposal.action}`;
      const list = l.amountBaseline.get(key) ?? [];
      list.push(proposal.amount);
      l.amountBaseline.set(key, list.slice(-20));
    }
    if (countVelocity) l.autoAllowTimes.push(now);
  }
  #recordAutoAllow(proposal: Proposal, recipientKey: string | null,
    recipientNovel: boolean, now: number): void {
    void recipientNovel;
    this.#recordKnown(proposal, recipientKey, now, true);
  }
  #mintExecutionToken(proposal: Proposal, tier: number, auto: boolean,
    now: number, presented: Presented = {}): Signed<ExecutionTokenDoc> {
    const doc: ExecutionTokenDoc = {
      v: 1, snapshotHash: executorSnapshotHash(proposal),
      agentId: proposal.agentId, callId: proposal.callId,
      envelopeHash: this.#envelope.envelopeHash, epoch: this.#envelope.doc.epoch,
      tier, auto, nonce: randomBytes(16).toString("hex"),
      issuedAt: now, expiresAt: now + this.#effectiveTokenTtlMs(),
      capabilityIds: (presented.capabilityChain ?? [])
        .map((c) => c?.doc?.id).filter((x): x is string => typeof x === "string"),
      approver: typeof presented.approvalToken?.doc?.approver === "string"
        ? presented.approvalToken.doc.approver : null,
      ledgerBinding: this.#ledgerBinding,
    };
    return signed(this.#checkerKey, AUTO_DOMAINS.executionToken, doc);
  }

  /* ---- execution: the ONLY path to the mock executor ---- */
  execute(tokenIn: unknown, snapshotIn: unknown):
    { ok: boolean; reason: string; output?: unknown } {
    // Phase 1 (inside the store transaction): validate + burn the token
    // nonce and COMMIT the burn. Phase 2: run the executor outside the
    // transaction, so a crash/re-entry during execution cannot replay
    // the token after restart.
    const phase = this.#withStore(() => this.#executeValidateAndBurn(tokenIn, snapshotIn));
    if (!phase.ok) return { ok: false, reason: phase.reason };
    try {
      const output = this.#executor.fn(phase.snapshot!);
      // Pass 2: executor contract is SYNCHRONOUS. A thenable return is
      // not success: the async work may complete after halt/revocation
      // or never, its rejection must not crash the host, and no
      // execution is recorded as proven. Outcome UNKNOWN, token burned.
      if (output !== null && (typeof output === "object" || typeof output === "function") &&
          typeof (output as { then?: unknown }).then === "function") {
        Promise.resolve(output as PromiseLike<unknown>).catch(() => { /* handled */ });
        return { ok: false,
          reason: "executor returned a thenable (async executor not supported; contract is synchronous): execution outcome UNKNOWN, token burned single-use, no execution recorded as proven" };
      }
      this.#executor.executions.push(
        { snapshotHash: phase.snapshotHash!, callId: phase.callId!, at: phase.now! });
      return { ok: true, reason: "executed exact allowed snapshot through gateway", output };
    } catch (e) {
      // Partial execution is possible: the executor may have acted
      // before throwing. Never claim "nothing executed".
      return { ok: false,
        reason: `executor threw after token burn: execution outcome UNKNOWN (partial execution possible; single-use, not retryable; reconcile out of band): ${errorText(e)}` };
    }
  }
  #executeValidateAndBurn(tokenIn: unknown, snapshotIn: unknown):
    { ok: boolean; reason: string; snapshot?: Proposal; snapshotHash?: string;
      callId?: string; now?: number } {
    const l = this.#ledger;
    try {
      const token = snapshotFreeze(tokenIn) as Signed<ExecutionTokenDoc>;
      const problem = signedEnvelopeProblem(token, AUTO_DOMAINS.executionToken, "execution token");
      if (problem) return { ok: false, reason: `execution refused: ${problem} (no token, no execution)` };
      const doc = token.doc;
      const strict = strictKeys(doc, ["v","snapshotHash","agentId","callId","envelopeHash",
        "epoch","tier","auto","nonce","issuedAt","expiresAt","capabilityIds",
        "approver","ledgerBinding"],
        "execution token doc");
      if (strict) return { ok: false, reason: `execution refused: ${strict}` };
      if (doc.v !== 1 || !isHex64(doc.snapshotHash) || !isCleanString(doc.agentId) ||
          !isCleanString(doc.callId) || !isHex64(doc.envelopeHash) ||
          !Number.isSafeInteger(doc.epoch) || doc.epoch < 1 ||
          !Number.isSafeInteger(doc.tier) || doc.tier < 0 || doc.tier > 3 ||
          typeof doc.auto !== "boolean" || !isCleanString(doc.nonce) ||
          !Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
          !Array.isArray(doc.capabilityIds) ||
          !doc.capabilityIds.every((x) => isCleanString(x)) ||
          !(doc.approver === null || isCleanString(doc.approver)) ||
          !isHex64(doc.ledgerBinding))
        return { ok: false, reason: "execution refused: execution token doc malformed (capability/approver/ledger binding required; pre-pass-2 tokens refuse, TTL <= 1h)" };
      if (doc.ledgerBinding !== this.#ledgerBinding)
        return { ok: false, reason: "execution refused: token bound to a different ledger partition/instance (cross-partition replay refused; host must singleton partition per envelope)" };
      const gateAdmin = this.#gate.runtimeRevocations();
      if (gateAdmin.paused)
        return { ok: false, reason: "execution refused: gate paused after allow, before execution (pending tokens die on pause)" };
      if (doc.approver !== null) {
        const approver = this.#policy.approversByName.get(doc.approver);
        if (!approver || approver.revoked || gateAdmin.revokedApprovers.includes(doc.approver))
          return { ok: false, reason: `execution refused: approver ${doc.approver} revoked after allow, before execution (pending human token dies with its approver)` };
      }
      if (doc.capabilityIds.some((id) => l.revokedCapabilities.has(id) ||
          gateAdmin.revokedCaps.includes(id)))
        return { ok: false, reason: "execution refused: capability revoked after allow, before execution" };
      if (token.publicKeyHex !== this.#policy.doc.checkerPublicKeyHex ||
          !verifyDoc(this.#policy.doc.checkerPublicKeyHex, AUTO_DOMAINS.executionToken, doc, token.signatureHex))
        return { ok: false, reason: "execution refused: token signature does not verify for the checker (forged token)" };
      if (doc.envelopeHash !== this.#envelope.envelopeHash || doc.epoch !== this.#envelope.doc.epoch)
        return { ok: false, reason: "execution refused: token bound to a different envelope/epoch" };
      if (this.#clockPoisoned())
        return { ok: false, reason: "execution refused: clock future-skew poison; logical time does not advance" };
      const now = this.#effectiveNow(true);
      this.#sweepChildren(now);
      this.#expireHaltIfDue(now);
      if (doc.expiresAt - doc.issuedAt > this.#effectiveTokenTtlMs())
        return { ok: false, reason: "execution refused: execution token TTL exceeds the current root-bound TTL (successor TTL narrowing binds pending child tokens)" };
      if (now > doc.expiresAt) return { ok: false, reason: "execution refused: execution token expired" };
      if (now < doc.issuedAt) return { ok: false, reason: "execution refused: execution token not yet valid" };
      if (l.revokedAgents.has(doc.agentId) ||
          (this.#envelope.ancestorAgentIds ?? []).some((a) => l.revokedAgents.has(a)) ||
          (doc.auto && (l.revokedEnvelopeHashes.has(doc.envelopeHash) ||
            (this.#envelope.ancestorEnvelopeHashes ?? [])
              .some((h) => l.revokedEnvelopeHashes.has(h)))))
        return { ok: false, reason: "execution refused: revoked after allow, before execution (ancestor revocation cascades)" };
      if (doc.auto && now > this.#envelope.doc.expiresAt)
        return { ok: false, reason: "execution refused: autonomous envelope/delegation expired after allow, before execution" };
      const child = this.#child();
      if (doc.auto && child?.released)
        return { ok: false, reason: "execution refused: delegation reservation released (expired/revoked) after allow, before execution" };
      if (doc.auto && l.halt)
        return { ok: false, reason: "execution refused: autonomous mode halted after allow, before execution" };
      let snapshot: Proposal;
      try { snapshot = snapshotFreeze(snapshotIn) as Proposal; }
      catch { return { ok: false, reason: "execution refused: executor snapshot malformed" }; }
      if (!isCleanString(snapshot.agentId) || executorSnapshotHash(snapshot) !== doc.snapshotHash ||
          snapshot.agentId !== doc.agentId || snapshot.callId !== doc.callId)
        return { ok: false, reason: "execution refused: executor snapshot does not match the allowed snapshot hash (tool/args/recipient/amount binding)" };
      if (doc.auto && this.#childEnvelopeHash !== null) {
        const rootDoc = this.#rootDoc();
        if (doc.tier > rootDoc.autoTierCeiling ||
            !rootDoc.actions.includes(snapshot.action) || now > rootDoc.expiresAt)
          return { ok: false, reason: "execution refused: root envelope successor narrowing (ceiling/actions/expiry) binds delegated children after allow, before execution" };
      }
      if (l.burnedExecutionNonces.has(doc.nonce))
        return { ok: false, reason: "execution refused: execution token already used (single-use, replay refused)" };
      l.burnedExecutionNonces.add(doc.nonce); // burn committed before executing
      return { ok: true, reason: "validated and burned", snapshot,
        snapshotHash: doc.snapshotHash, callId: doc.callId, now };
    } catch (e) {
      return { ok: false, reason: `execution refused: ${errorText(e)}` };
    }
  }
  /** Evaluate + execute in one step. Executes the gate's frozen proposal
   * snapshot (or the engine snapshot on the Tier 2 auto path), never the
   * caller's mutable object. */
  call(proposalIn: unknown, presentedIn: Presented = {}):
    { result: AutoResult; execution?: { ok: boolean; reason: string; output?: unknown } } {
    const result = this.evaluate(proposalIn, presentedIn);
    if (result.verdict !== "allow" || !result.executionToken) return { result };
    const snapshot = result.gateResult?.proposalSnapshot ??
      (snapshotFreeze(proposalIn) as Proposal);
    try {
      return { result, execution: this.execute(result.executionToken, snapshot) };
    } catch (e) {
      // Pass 2 recovery: evaluate committed (debit/burns) but the
      // execute burn-commit threw; executor never ran. Hand back the
      // result + token so the caller can restart the gateway and
      // execute exactly once from durable state, instead of losing
      // the token to an exception. This gateway is fork-poisoned
      // until restart; retrying execute here refuses by burn set.
      return { result, execution: { ok: false,
        reason: `execute burn-commit failed before executor ran (no execution; restart gateway and execute the returned token once to recover, or let it expire): ${errorText(e)}` } };
    }
  }

  /* ---- simulation dry-run: no mutation, no receipts, no burns ----
   * Round 2 gate projection: with presented material per item, the gate
   * verdict is re-derived purely (forbids, policy caps, capability
   * chain/covers, presenter binding, tier derivation, evidence,
   * cert/token presence+binding, replay, combined caps) on cloned
   * state. Remaining divergence is labelled per item, never hidden:
   * runtime pause / refusal-rate state, certificate allowanceHash drift
   * across a sequence, session-minted presenter proof when none is
   * presented, and gate-clock vs simulation-time differences. Without
   * presented material only the autonomous layer is projected. */
  simulate(itemsIn: SimulateItem[]): SimulateResult {
    let items: SimulateItem[];
    try { items = plainArrayValues(itemsIn, "simulate items", PLAIN_ARRAY_INTAKE_MAX) as SimulateItem[]; }
    catch { throw new AutonomousError("simulate items must be a list (plain list only; malformed simulation input refused, no state touched)"); }
    this.#syncRead();
    const stateHashBefore = this.stateHash();
    const l = this.#ledger;
    const env = this.#envelope.doc;
    const root = this.#rootDoc();
    const simIsChild = this.#childEnvelopeHash !== null;
    const simEffCeiling = simIsChild
      ? Math.min(env.autoTierCeiling, root.autoTierCeiling) : env.autoTierCeiling;
    const simEffExpiresAt = simIsChild
      ? Math.min(env.expiresAt, root.expiresAt) : env.expiresAt;
    const simEffIssuedAt = simIsChild
      ? Math.max(env.issuedAt, root.issuedAt) : env.issuedAt;
    // Pass 3: gate admin state (pause / approver / capability
    // revocation) is projected from a runtime snapshot at simulation
    // start instead of being silently unmodelled: a paused gate or a
    // revoked approver/capability must not project an allow.
    const gateAdmin = this.#gate.runtimeRevocations();
    const sim = {
      availableMilli: l.availableMilli, reservedMilli: l.reservedMilli,
      refillRemainder: l.refillRemainder, lastRefillAt: l.lastRefillAt,
      highWaterMs: l.highWaterMs,
      halted: l.halt !== null, haltReason: l.halt?.reason ?? null,
      haltAutoResumeAt: l.halt?.autoResumeAt ?? null,
      knownRecipients: new Set(l.knownRecipients),
      autoAllowTimes: [...l.autoAllowTimes], refusalTimes: [...l.refusalTimes],
      newRecipientEvents: [...l.newRecipientEvents],
      amountBaseline: new Map([...l.amountBaseline].map(([k, v]) => [k, [...v]])),
      shareRemainingMilli: this.#child()?.shareRemainingMilli ?? null,
      burnedCalls: new Set(l.burnedCalls),
      burnedPresenterNonces: new Set(l.burnedPresenterNonces),
      burnedCertNonces: new Set(l.burnedCertNonces),
      burnedApprovalNonces: new Set(l.burnedApprovalNonces),
      spendEvents: [...l.spendEvents],
      gateSpendEvents: [...this.#gate.spendEventsSnapshot()],
    };
    const results: SimulateResult["results"] = [];
    let budgetExhaustionIndex: number | null = null;
    let gateNotSimulated = false;

    const combinedProblem = (proposal: Proposal, amount: bigint | undefined,
      now: number): string | null =>
      this.#combinedCapProblem(proposal, amount, now, sim.spendEvents);

    type GateProjection = { verdict: AutoVerdict; tier: RiskTier;
      reasonCode: string; divergence: string | null };
    const projectGate = (proposal: Proposal, presented: Presented,
      cls: Classification, now: number): GateProjection => {
      const divergence: string[] = [
        "gate refusal-rate state and gate clock not simulated; pause/approver/capability revocation projected from the gate runtime snapshot at simulation start (admin acts after simulation can still refuse)"];
      const rule = this.#policy.rulesByAction.get(proposal.action);
      const reg = this.#policy.toolsByName.get(proposal.tool);
      if (reg && cls.effects.length !== reg.effects.length)
        divergence.push("classifier effects are the registry+rule union; the gate derives tier from registry effects alone, so gateTierProjected can differ from the real gate tier when a tool is registered narrower than its rule (engine verdict follows the union)");
      const amount = proposal.amount === undefined
        ? undefined : parseAmount(proposal.amount) ?? undefined;
      const prelim = preliminaryTier(this.#policy, cls.effects, amount, proposal.action);
      if (!rule || !reg) return { verdict: "halt_unknown", tier: 4,
        reasonCode: "unknown_action_or_tool", divergence: divergence.join("; ") };
      const appl = applicability(cls.effects, proposal, rule);
      if (matchForbid(this.#policy, { action: proposal.action, tool: proposal.tool,
          recipient: proposal.recipient, effects: cls.effects, amount,
          recipientApplicable: appl.recipientApplicable,
          amountApplicable: appl.amountApplicable }))
        return { verdict: "refuse", tier: prelim, reasonCode: "forbidden", divergence: divergence.join("; ") };
      if (this.#policy.doc.paused === true || gateAdmin.paused)
        return { verdict: "refuse", tier: prelim, reasonCode: "paused", divergence: divergence.join("; ") };
      if (rule.maxAmount !== undefined && amount !== undefined &&
          amount > parseAmount(rule.maxAmount)!)
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "over_policy_cap", divergence: divergence.join("; ") };
      if (rule.allowedRecipients !== undefined && proposal.recipient !== undefined &&
          !rule.allowedRecipients.includes(proposal.recipient))
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "recipient_not_allowed", divergence: divergence.join("; ") };
      if (rule.allowedTools !== undefined && !rule.allowedTools.includes(proposal.tool))
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "tool_not_allowed", divergence: divergence.join("; ") };
      if (rule.allowedMints !== undefined && proposal.mint !== undefined &&
          !rule.allowedMints.includes(proposal.mint))
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "mint_not_allowed", divergence: divergence.join("; ") };
      // Gate caps see gate spend only (engine combined caps are checked
      // separately in the simulation flow, mirroring evaluate()).
      if (rule.periodLimit !== undefined && amount !== undefined && amount > 0n &&
          windowSum(sim.gateSpendEvents, proposal.action, rule.periodSeconds!, now) +
            amount > parseAmount(rule.periodLimit)!)
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "over_period_cap", divergence: divergence.join("; ") };
      if (this.#policy.doc.globalPeriodLimit !== undefined && amount !== undefined &&
          amount > 0n &&
          windowSum(sim.gateSpendEvents, null, this.#policy.doc.globalPeriodSeconds!, now) +
            amount > parseAmount(this.#policy.doc.globalPeriodLimit)!)
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "over_global_cap", divergence: divergence.join("; ") };
      const callCap = callCapFor(rule, amount);
      if (callCap && windowCount(sim.gateSpendEvents, proposal.action,
          callCap.seconds, now) + 1 > callCap.limit)
        return { verdict: "refuse", tier: Math.max(prelim, 2) as RiskTier,
          reasonCode: "over_call_cap", divergence: divergence.join("; ") };
      let capability: CapabilityDoc | undefined;
      let covers = false;
      let capabilityHash: string | undefined;
      if (presented.capabilityChain !== undefined) {
        const checked = verifyCapabilityChain(presented.capabilityChain,
          this.#policy, now,
          new Set([...l.revokedCapabilities, ...gateAdmin.revokedCaps]));
        if (!checked.ok || !checked.leaf)
          return { verdict: "refuse", tier: prelim,
            reasonCode: "capability_refused", divergence: divergence.join("; ") };
        capability = checked.leaf; capabilityHash = checked.chainHash;
        if (capability.holder !== proposal.agentId)
          return { verdict: "refuse", tier: prelim,
            reasonCode: "presenter_not_leaf_holder", divergence: divergence.join("; ") };
        covers = capabilityCovers(capability, { action: proposal.action,
          tool: proposal.tool, effects: cls.effects, recipient: proposal.recipient,
          mint: proposal.mint, amount, ...appl });
      }
      const proof = presented.presenterProof;
      if (!proof) {
        divergence.push("no presenter proof presented: projection assumes the gate session-mints one; a non-session gate would refuse presenter_proof_required");
      } else {
        const agent = this.#policy.agentsById.get(proposal.agentId);
        const d = proof.doc;
        if (!agent || !d || proof.signer !== proposal.agentId ||
            d.holder !== proposal.agentId || d.agentId !== proposal.agentId ||
            d.callId !== proposal.callId ||
            d.actionHash !== actionHashOf(proposal) ||
            d.capabilityChainHash !== (capabilityHash ?? null) ||
            d.policyHash !== this.#policy.policyHash ||
            !isCleanString(d.nonce) || d.issuedAt > now || now > d.expiresAt ||
            !(d.expiresAt > d.issuedAt) ||
            d.expiresAt - d.issuedAt > this.#policy.doc.approvalMaxAgeMs ||
            d.holderPublicKeyHex !== agent.publicKeyHex ||
            proof.publicKeyHex !== agent.publicKeyHex ||
            !verifyDoc(agent.publicKeyHex, "neuron-authority/presenter-proof/v3", d, proof.signatureHex))
          return { verdict: "refuse", tier: prelim,
            reasonCode: "presenter_proof_refused", divergence: divergence.join("; ") };
        if (sim.burnedPresenterNonces.has(`${proposal.agentId}:${d.nonce}`))
          return { verdict: "refuse", tier: prelim,
            reasonCode: "presenter_proof_replay", divergence: divergence.join("; ") };
      }
      const tier = deriveTier({ policy: this.#policy, effects: cls.effects,
        action: proposal.action, irreversibleOnPerson: proposal.irreversibleOnPerson,
        reg, amount, capabilityTierCeiling: capability?.tierCeiling,
        capabilityPresent: capability !== undefined, covers });
      const evidence = presented.evidence ?? [];
      for (const ev of evidence) {
        const v = checkEvidence(ev, this.#policy, Math.min(tier, 3) as 0 | 1 | 2 | 3, now);
        if (v.status === "malformed" || v.status === "disputed")
          return { verdict: "halt_unknown", tier: 4,
            reasonCode: `evidence_${v.status}`, divergence: divergence.join("; ") };
        if (v.status !== "ok")
          return { verdict: "refuse", tier, reasonCode: `evidence_${v.status}`,
            divergence: divergence.join("; ") };
      }
      if (tier >= 2) {
        const required = tier === 3
          ? this.#policy.doc.evidence.requiredTier3
          : this.#policy.doc.evidence.requiredTier2;
        const used = new Set<string>(); const missing: string[] = [];
        for (const k of required) {
          const h = evidence.find((e) => e.kind === k && !used.has(e.hash))?.hash;
          if (!h) missing.push(k); else used.add(h);
        }
        if (missing.length > 0)
          return { verdict: "escalate", tier, reasonCode: "evidence_required",
            divergence: divergence.join("; ") };
      }
      const certProblem = (): string | null => {
        const cert = presented.certificate!;
        if (cert.v !== 2 || cert.agentId !== proposal.agentId ||
            cert.callId !== proposal.callId ||
            cert.actionHash !== actionHashOf(proposal) ||
            cert.policyHash !== this.#policy.policyHash ||
            cert.capabilityChainHash !== (capabilityHash ?? null) ||
            cert.evidenceHash !== evidenceHashOf(evidence) ||
            (tier >= 2 && cert.tier !== tier) || !isCleanString(cert.nonce) ||
            !Number.isSafeInteger(cert.expiresAt) || now > cert.expiresAt ||
            cert.expiresAt - now > this.#policy.doc.approvalMaxAgeMs)
          return "certificate_mismatch";
        if (sim.burnedCertNonces.has(`${proposal.agentId}:${cert.nonce}`))
          return "certificate_replay";
        return null;
      };
      const tokenProblem = (): string | null => {
        const token = presented.approvalToken!;
        const d = token.doc;
        const approver = d ? this.#policy.approversByName.get(d.approver) : undefined;
        if (!d || !approver || approver.revoked ||
            gateAdmin.revokedApprovers.includes(d.approver) ||
            token.signer !== d.approver ||
            token.publicKeyHex !== approver.publicKeyHex ||
            !verifyDoc(approver.publicKeyHex, "neuron-authority/approval/v3", d, token.signatureHex) ||
            d.agentId !== proposal.agentId || d.callId !== proposal.callId ||
            d.actionHash !== actionHashOf(proposal) ||
            d.policyHash !== this.#policy.policyHash ||
            d.capabilityChainHash !== (capabilityHash ?? null) ||
            d.evidenceHash !== evidenceHashOf(evidence) ||
            d.action !== proposal.action || d.tool !== proposal.tool ||
            d.effect !== proposal.effect ||
            d.recipient !== (proposal.recipient ?? null) ||
            d.amount !== (proposal.amount ?? null) ||
            d.mint !== (proposal.mint ?? null) ||
            d.modelOutputHash !== (proposal.modelReceipt?.outputHash ?? null) ||
            !isCleanString(d.nonce) ||
            d.issuedAt > now || now > d.expiresAt ||
            !(d.expiresAt > d.issuedAt) ||
            d.expiresAt - d.issuedAt > this.#policy.doc.approvalMaxAgeMs ||
            now - d.issuedAt > this.#policy.doc.approvalMaxAgeMs ||
            (tier >= 2 && d.tier !== tier))
          return "approval_refused";
        if (sim.burnedApprovalNonces.has(`${d.approver}:${d.nonce}`))
          return "approval_replay";
        return null;
      };
      if (presented.certificate !== undefined)
        divergence.push("certificate allowanceHash not simulated (allowance drift across the sequence can refuse a projected allow)");
      if (presented.approvalToken !== undefined)
        divergence.push("approval rendering (WYSIWYS) not simulated");
      if (tier <= 1) {
        if (presented.certificate) {
          const p = certProblem();
          if (p) return { verdict: "refuse", tier, reasonCode: p, divergence: divergence.join("; ") };
        }
        if (presented.approvalToken) {
          const p = tokenProblem();
          if (p) return { verdict: "refuse", tier, reasonCode: p, divergence: divergence.join("; ") };
        }
        return { verdict: "allow", tier, reasonCode: tier === 0 ? "allow_read" : "allow_bounded",
          divergence: divergence.join("; ") };
      }
      if (!presented.certificate)
        return { verdict: "escalate", tier, reasonCode: "certificate_required",
          divergence: divergence.join("; ") };
      const cp = certProblem();
      if (cp) return { verdict: "refuse", tier, reasonCode: cp, divergence: divergence.join("; ") };
      if (!presented.approvalToken)
        return { verdict: "escalate", tier, reasonCode: "approval_required",
          divergence: divergence.join("; ") };
      const tp = tokenProblem();
      if (tp) return { verdict: "refuse", tier, reasonCode: tp, divergence: divergence.join("; ") };
      return { verdict: "allow", tier, reasonCode: "allow_approved",
        divergence: divergence.join("; ") };
    };

    for (let index = 0; index < items.length; index++) {
      const item = items[index];
      let proposal: Proposal | null = null;
      let presented: Presented | undefined;
      const itemMalformed = !item || typeof item !== "object" || Array.isArray(item) ||
        (item.at !== undefined && !Number.isSafeInteger(item.at));
      if (!itemMalformed) {
        try { proposal = snapshotFreeze(item.proposal) as Proposal; } catch { proposal = null; }
        if (item.presented !== undefined) {
          const snap = snapshotPresented(item.presented);
          presented = snap.presented ?? {};
          if (snap.problem) {
            // Mirror evaluate(): presented material is never ignored.
            const rawAt0 = item.at ?? this.#effectiveNow(false);
            void rawAt0;
            results.push({ verdict: "refuse", tier: 4,
              reasonCode: "presented_malformed", reason: snap.problem,
              debitMilli: 0, projectedAvailableMilli: sim.availableMilli,
              gateVerdictProjected: "not_simulated", gateTierProjected: null,
              divergence: null });
            continue;
          }
        }
      }
      // Pass 3: default simulation time is the RAW clock, so a
      // future-poisoned clock projects clock_future_skew like evaluate
      // instead of silently simulating at the high-water mark.
      const rawDefault = Number.isSafeInteger(this.#rawNow())
        ? this.#rawNow() : this.#effectiveNow(false);
      const rawAt = itemMalformed ? rawDefault : (item.at ?? rawDefault);
      const simEffSkewMs = simIsChild
        ? Math.min(env.maxClockSkewMs, root.maxClockSkewMs) : env.maxClockSkewMs;
      const poisoned = sim.highWaterMs > 0 && rawAt > sim.highWaterMs + simEffSkewMs;
      const now = poisoned ? sim.highWaterMs : Math.max(rawAt, sim.highWaterMs);
      if (!poisoned && rawAt > sim.highWaterMs) sim.highWaterMs = rawAt;
      if (sim.lastRefillAt === 0) sim.lastRefillAt = now;
      else if (now > sim.lastRefillAt) {
        const total = (now - sim.lastRefillAt) * root.budget.refillMilliPerSecond +
          sim.refillRemainder;
        sim.availableMilli = Math.min(root.budget.capacityMilli,
          sim.availableMilli + Math.floor(total / 1000));
        sim.refillRemainder = sim.availableMilli >= root.budget.capacityMilli
          ? 0 : total % 1000;
        sim.lastRefillAt = now;
      }
      if (sim.halted && sim.haltAutoResumeAt !== null && now >= sim.haltAutoResumeAt) {
        sim.halted = false; sim.haltReason = null; sim.haltAutoResumeAt = null;
        sim.refusalTimes = [];
      }
      const spendable = sim.shareRemainingMilli !== null
        ? Math.min(sim.shareRemainingMilli,
            sim.availableMilli - (sim.reservedMilli - sim.shareRemainingMilli))
        : sim.availableMilli - sim.reservedMilli;
      const push = (verdict: AutoVerdict, tier: RiskTier, reasonCode: string,
        reason: string, debitMilli = 0,
        gate: GateProjection | null = null) => {
        if (reasonCode === "budget_exhausted" && budgetExhaustionIndex === null)
          budgetExhaustionIndex = index;
        if (presented === undefined) gateNotSimulated = true;
        results.push({ verdict, tier, reasonCode, reason, debitMilli,
          projectedAvailableMilli: sim.availableMilli,
          gateVerdictProjected: gate?.verdict ?? "not_simulated",
          gateTierProjected: gate?.tier ?? null,
          divergence: [gate ? gate.divergence
              : "gate not simulated (no presented material supplied for this item)",
            ...(this.#childEnvelopeHash !== null
              ? ["delegation reservation sweep projected from share only"] : [])]
            .filter(Boolean).join("; ") || null });
      };
      const recordSimAllow = (amount: bigint | undefined, auto: boolean,
        recipientKey: string | null, novel: boolean) => {
        const callKey = `${proposal!.agentId}:${proposal!.callId}`;
        sim.burnedCalls.add(callKey);
        if (presented?.presenterProof?.doc?.nonce)
          sim.burnedPresenterNonces.add(
            `${proposal!.agentId}:${presented.presenterProof.doc.nonce}`);
        if (presented?.certificate?.nonce)
          sim.burnedCertNonces.add(`${proposal!.agentId}:${presented.certificate.nonce}`);
        if (presented?.approvalToken?.doc?.nonce)
          sim.burnedApprovalNonces.add(
            `${presented.approvalToken.doc.approver}:${presented.approvalToken.doc.nonce}`);
        const event: SpendEvent = { action: proposal!.action,
          amount: (amount ?? 0n).toString(), at: now, callKey };
        sim.spendEvents.push(event);
        if (!auto || gateSpends) sim.gateSpendEvents.push(event);
        if (auto) {
          sim.autoAllowTimes.push(now);
          if (recipientKey && novel) {
            sim.knownRecipients.add(recipientKey);
            sim.newRecipientEvents.push({ key: recipientKey, at: now });
          }
          if (proposal!.amount !== undefined) {
            const key = `${proposal!.agentId}:${proposal!.action}`;
            const list = sim.amountBaseline.get(key) ?? [];
            list.push(proposal!.amount);
            sim.amountBaseline.set(key, list.slice(-20));
          }
        }
      };
      let gateSpends = true;
      if (itemMalformed || !proposal || !isCleanString(proposal.agentId) ||
          !isCleanString(proposal.callId) || !isCleanString(proposal.tool) ||
          !isCleanString(proposal.action)) {
        push("halt_unknown", 4, "malformed_proposal", "proposal/item malformed; unknown halts");
        continue;
      }
      if (poisoned) {
        push("halt_unknown", 4, "clock_future_skew",
          "raw time beyond high-water + signed skew; halts, no refill");
        continue;
      }
      const isDoc = (v: unknown): boolean =>
        !!v && typeof v === "object" && !Array.isArray(v);
      if (presented?.approvalToken !== undefined && !isDoc(presented.approvalToken)) {
        push("refuse", 4, "approval_malformed_presented", "presented token malformed");
        continue;
      }
      if (presented?.certificate !== undefined && !isDoc(presented.certificate)) {
        push("refuse", 4, "certificate_malformed_presented", "presented certificate malformed");
        continue;
      }
      const humanPath = presented?.approvalToken !== undefined;
      if (l.revokedAgents.has(proposal.agentId) ||
          (this.#envelope.ancestorAgentIds ?? []).some((a) => l.revokedAgents.has(a))) {
        push("refuse", 4, "agent_revoked", "agent/ancestor revoked");
        continue;
      }
      const capIds = (presented?.capabilityChain ?? [])
        .map((c) => c?.doc?.id).filter(Boolean) as string[];
      if (capIds.some((id) => l.revokedCapabilities.has(id))) {
        push("refuse", 4, "capability_revoked", "capability revoked");
        continue;
      }
      if (sim.burnedCalls.has(`${proposal.agentId}:${proposal.callId}`)) {
        push("refuse", 4, "call_replay", "callId already allowed (projected)");
        continue;
      }
      const recipientKey = proposal.recipient !== undefined
        ? `${proposal.agentId}:${proposal.recipient}` : null;
      const novel = recipientKey !== null && !sim.knownRecipients.has(recipientKey);
      const cls = classifyAutoTier(this.#policy, proposal, { recipientNovel: novel });
      const amount = proposal.amount === undefined
        ? undefined : parseAmount(proposal.amount) ?? undefined;
      const gate: GateProjection | null = presented === undefined
        ? null : projectGate(proposal, presented, cls, now);

      if (humanPath) {
        const capProblem = combinedProblem(proposal, amount, now);
        if (capProblem) {
          push("refuse", Math.max(cls.tier, 2) as RiskTier, "over_combined_cap",
            capProblem, 0, gate);
          continue;
        }
        if (gate!.verdict === "allow") {
          recordSimAllow(amount, false, recipientKey, novel);
          push("allow", gate!.tier, "allow_human_approved",
            "projected named-human allow; no budget debit", 0, gate);
        } else {
          push(gate!.verdict, gate!.tier, gate!.reasonCode,
            "projected gate verdict stands on human path", 0, gate);
        }
        continue;
      }
      if (proposal.agentId !== env.agentId) {
        push("refuse", 4, "agent_mismatch", "proposal agent does not match envelope agent", 0, gate);
        continue;
      }
      if (l.revokedEnvelopeHashes.has(this.#envelope.envelopeHash) ||
          (this.#envelope.ancestorEnvelopeHashes ?? [])
            .some((h) => l.revokedEnvelopeHashes.has(h))) {
        push("refuse", 4, "envelope_revoked", "envelope/ancestor revoked", 0, gate);
        continue;
      }
      if (now < simEffIssuedAt) {
        push("escalate", 4, "envelope_not_yet_valid", "envelope not yet valid", 0, gate);
        continue;
      }
      if (now > simEffExpiresAt) {
        push("escalate", 4, "envelope_expired", "envelope expired", 0, gate);
        continue;
      }
      if (sim.halted) {
        push("halt_unknown", 4, "anomaly_halt", `halted: ${sim.haltReason}`, 0, gate);
        continue;
      }
      if (!env.actions.includes(proposal.action) ||
          (simIsChild && !root.actions.includes(proposal.action))) {
        push("escalate", cls.tier, "action_not_in_envelope", "action not in envelope (root bound applies to children)", 0, gate);
        continue;
      }
      if (cls.unknown) {
        push("halt_unknown", 4, "unknown_effect_or_tool", cls.reason, 0, gate);
        sim.refusalTimes.push(now);
        const a = root.anomaly;
        if (sim.refusalTimes.filter((t) => t > now - a.refusalWindowMs).length >= a.refusalMax) {
          sim.halted = true; sim.haltReason = "repeated refusals (projected)";
          sim.haltAutoResumeAt = now + a.refusalWindowMs;
        }
        continue;
      }
      if (cls.tier === 3) {
        push("escalate", 3, "tier3_named_human", "Tier 3: named human only, never auto", 0, gate);
        continue;
      }
      if (cls.tier > simEffCeiling) {
        push("escalate", cls.tier, "above_auto_ceiling", "above signed auto-tier ceiling", 0, gate);
        continue;
      }
      const a = root.anomaly;
      let anomaly: string | null = null;
      if (sim.autoAllowTimes.filter((t) => t > now - a.velocityWindowMs).length >=
          a.velocityMaxAutoActions) anomaly = "velocity burst (projected)";
      else if (novel && sim.newRecipientEvents.filter((e) => e.at > now - a.churnWindowMs).length >=
          a.churnMaxNewRecipients) anomaly = "recipient churn (projected)";
      else if (amount !== undefined && amount >= parseAmount(a.spikeMinAmount)!) {
        const baseline = sim.amountBaseline.get(`${proposal.agentId}:${proposal.action}`) ?? [];
        if (baseline.length >= 3) {
          const sorted = baseline.map((x) => parseAmount(x)!).sort((x, y) => (x < y ? -1 : 1));
          const median = sorted[Math.floor(sorted.length / 2)];
          if (median > 0n && amount > median * BigInt(a.spikeFactor))
            anomaly = "amount spike (projected)";
        }
      }
      if (anomaly) {
        sim.halted = true; sim.haltReason = anomaly; sim.haltAutoResumeAt = null;
        push("halt_unknown", 4, "anomaly_halt", anomaly, 0, gate);
        continue;
      }
      const debitTier = Math.min(Math.max(cls.tier, gate?.tier ?? cls.tier), 2) as 0 | 1 | 2;
      const debit = debitMilliFor(root.budget, debitTier, amount, novel);
      if (debit > root.budget.perActionDebitCapMilli) {
        push("escalate", cls.tier, "debit_above_per_action_cap", "debit above per-action cap", 0, gate);
        continue;
      }
      if (debit > spendable) {
        push("escalate", cls.tier, "budget_exhausted", "projected budget exhausted; escalate", 0, gate);
        continue;
      }
      if (cls.tier <= 1) {
        const capProblem = combinedProblem(proposal, amount, now);
        if (capProblem) {
          push("refuse", cls.tier, "over_combined_cap", capProblem, 0, gate);
          continue;
        }
      }
      if (gate !== null && gate.verdict !== "allow") {
        const override = gate.verdict === "escalate" && gate.tier === 2 &&
          (gate.reasonCode === "approval_required" ||
           gate.reasonCode === "certificate_required") &&
          presented!.certificate === undefined && simEffCeiling >= 2 &&
          cls.tier === 2;
        if (!override) {
          push(gate.verdict, gate.tier, gate.reasonCode,
            "projected gate verdict stands (no autonomous override)", 0, gate);
          if (gate.verdict === "refuse" || gate.verdict === "halt_unknown") {
            sim.refusalTimes.push(now);
            if (sim.refusalTimes.filter((t) => t > now - a.refusalWindowMs).length >= a.refusalMax) {
              sim.halted = true; sim.haltReason = "repeated refusals (projected)";
              sim.haltAutoResumeAt = now + a.refusalWindowMs;
            }
          }
          continue;
        }
        // Tier 2 override projection: capability must cover at ceiling 2
        // and combined caps must hold, mirroring #tier2AutoProblem.
        const chain = presented!.capabilityChain;
        const checked = chain?.length
          ? verifyCapabilityChain(chain, this.#policy, now, l.revokedCapabilities)
          : null;
        const leaf = checked?.ok ? checked.leaf : undefined;
        const rule = this.#policy.rulesByAction.get(proposal.action)!;
        const covers = leaf !== undefined && leaf.holder === proposal.agentId &&
          leaf.tierCeiling >= 2 && capabilityCovers(leaf, {
            action: proposal.action, tool: proposal.tool, effects: cls.effects,
            recipient: proposal.recipient, mint: proposal.mint, amount,
            ...applicability(cls.effects, proposal, rule) });
        const capProblem = combinedProblem(proposal, amount, now);
        const intrinsicTier2 = cls.effects.some((e) =>
          ["external_send","data_release","permission_change"].includes(e));
        const allowanceProblem =
          !intrinsicTier2 && rule.autoTierCeiling === 0
            ? "allowance state: rule autoTierCeiling is 0 (projected)"
            : amount !== undefined && rule.askFirstAbove !== undefined &&
                amount > parseAmount(rule.askFirstAbove)! &&
                env.askFirstAutoGranted !== true
              ? "ask-first state without signed askFirstAutoGranted grant (projected)"
              : amount !== undefined && env.askFirstAutoMaxAmount !== undefined &&
                  amount > parseAmount(env.askFirstAutoMaxAmount)!
                ? "ask-first bound askFirstAutoMaxAmount exceeded (projected)"
                : null;
        if (!covers || capProblem || allowanceProblem) {
          push("escalate", 2, "tier2_auto_not_covered",
            allowanceProblem ?? capProblem ??
              "capability does not cover at Tier 2 (projected)", 0, gate);
          continue;
        }
        gateSpends = false; // gate escalated: no gate spend event
      }
      sim.availableMilli -= debit;
      if (sim.shareRemainingMilli !== null) {
        sim.shareRemainingMilli -= debit; sim.reservedMilli -= debit;
      }
      recordSimAllow(amount, true, recipientKey, novel);
      push("allow", gate?.tier ?? cls.tier,
        gate !== null && gate.verdict === "escalate"
          ? "allow_auto_tier2" : "allow_auto_projected",
        gate !== null
          ? "projected auto-allow (gate verdict projected)"
          : "projected auto-allow (gate not simulated)", debit, gate);
    }
    return { results, projectedAvailableMilli: sim.availableMilli,
      projectedHalted: sim.halted, projectedHaltReason: sim.haltReason,
      budgetExhaustionIndex, gateNotSimulated,
      stateHashBefore, stateHashAfter: this.stateHash() };
  }

  /* ---- revocation / halt reset / envelope install ---- */
  revoke(envIn: Signed<RevocationDoc>): { ok: boolean; reason: string } {
    return this.#withStore(() => this.#revoke(envIn));
  }
  #revoke(envIn: Signed<RevocationDoc>): { ok: boolean; reason: string } {
    const l = this.#ledger;
    try {
      const snap = snapshotFreeze(envIn);
      const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.revocation, "revocation");
      if (problem) return { ok: false, reason: problem };
      const doc = snap.doc;
      const strict = strictKeys(doc, ["v","issuer","policyHash","envelopeHash","epoch",
        "targetKind","targetId","nonce","issuedAt","expiresAt"], "revocation doc");
      if (strict) return { ok: false, reason: strict };
      if (doc.v !== 1 || doc.issuer !== this.#policy.doc.issuer)
        return { ok: false, reason: "revocation issuer mismatch" };
      if (doc.policyHash !== this.#policy.policyHash)
        return { ok: false, reason: "revocation bound to a different policy" };
      if (snap.signer !== doc.issuer || snap.publicKeyHex !== this.#policy.issuerPublicKeyHex ||
          !verifyDoc(this.#policy.issuerPublicKeyHex, AUTO_DOMAINS.revocation, doc, snap.signatureHex))
        return { ok: false, reason: "revocation signature does not verify for the issuer" };
      const now = this.#effectiveNow(true);
      if (!isCleanString(doc.nonce) || !isCleanString(doc.targetId) ||
          !Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
          doc.expiresAt <= doc.issuedAt)
        return { ok: false, reason: "revocation doc malformed" };
      if (now < doc.issuedAt || now > doc.expiresAt)
        return { ok: false, reason: "revocation doc expired/future at monotonic decision time" };
      const nonceKey = `revoke:${doc.nonce}`;
      if (l.adminNonces.has(nonceKey)) return { ok: false, reason: "revocation nonce replay" };
      if (doc.targetKind === "envelope" &&
          (doc.envelopeHash !== this.#envelope.envelopeHash || doc.epoch !== this.#envelope.doc.epoch))
        return { ok: false, reason: "envelope revocation does not name the live envelope hash/epoch" };
      l.adminNonces.add(nonceKey);
      if (doc.targetKind === "envelope") l.revokedEnvelopeHashes.add(doc.envelopeHash);
      else if (doc.targetKind === "agent")
        l.revokedAgents.set(doc.targetId,
          doc.targetId === l.rootAgentId ? l.rootEpoch : this.#envelope.doc.epoch);
      else if (doc.targetKind === "capability") l.revokedCapabilities.add(doc.targetId);
      else return { ok: false, reason: "unknown revocation targetKind" };
      this.#sweepChildren(now);
      this.#appendReceipt({ kind: "revocation", at: now, agentId: this.#envelope.doc.agentId,
        callId: null, verdict: "revoke", tier: 4,
        reasonCode: `revoked_${doc.targetKind}`, payloadHash: hashJson(doc),
        snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
      return { ok: true, reason: `${doc.targetKind} ${doc.targetId} revoked effective immediately` };
    } catch (e) { return { ok: false, reason: `revocation malformed: ${errorText(e)}` }; }
  }

  /** Signed reset by issuer or a named non-revoked approver, bound to the
   * exact haltId. Clears the halt and anomaly windows; budget debits,
   * revocations, and burned calls are NOT restored. */
  resetHalt(envIn: Signed<HaltResetDoc>): { ok: boolean; reason: string } {
    return this.#withStore(() => this.#resetHalt(envIn));
  }
  #resetHalt(envIn: Signed<HaltResetDoc>): { ok: boolean; reason: string } {
    const l = this.#ledger;
    try {
      if (this.#childEnvelopeHash !== null)
        return { ok: false, reason: "halt reset is a root-envelope act; a delegated child gateway cannot clear the shared halt" };
      if (!l.halt) return { ok: false, reason: "not halted; nothing to reset" };
      const snap = snapshotFreeze(envIn);
      const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.haltReset, "halt reset");
      if (problem) return { ok: false, reason: problem };
      const doc = snap.doc;
      const strict = strictKeys(doc, ["v","issuer","policyHash","envelopeHash","haltId",
        "nonce","issuedAt","expiresAt"], "halt reset doc");
      if (strict) return { ok: false, reason: strict };
      if (doc.v !== 1 || doc.policyHash !== this.#policy.policyHash ||
          doc.envelopeHash !== this.#envelope.envelopeHash)
        return { ok: false, reason: "halt reset bound to a different policy/envelope" };
      if (doc.haltId !== l.halt.haltId)
        return { ok: false, reason: "halt reset does not name the live haltId (stale reset refused)" };
      const isIssuer = snap.publicKeyHex === this.#policy.issuerPublicKeyHex &&
        snap.signer === this.#policy.doc.issuer &&
        verifyDoc(this.#policy.issuerPublicKeyHex, AUTO_DOMAINS.haltReset, doc, snap.signatureHex);
      const approver = this.#policy.approversByName.get(snap.signer);
      const isApprover = !!approver && !approver.revoked &&
        snap.publicKeyHex === approver.publicKeyHex &&
        verifyDoc(approver.publicKeyHex, AUTO_DOMAINS.haltReset, doc, snap.signatureHex);
      if (!isIssuer && !isApprover)
        return { ok: false, reason: "halt reset requires the issuer or a named non-revoked approver signature" };
      const now = this.#effectiveNow(true);
      if (!isCleanString(doc.nonce) || now < doc.issuedAt || now > doc.expiresAt)
        return { ok: false, reason: "halt reset expired/future at monotonic decision time" };
      const nonceKey = `reset:${snap.publicKeyHex}:${doc.nonce}`;
      if (l.adminNonces.has(nonceKey)) return { ok: false, reason: "halt reset nonce replay" };
      const recentResets = l.resetTimes.filter((t) => t > now - 3600_000).length;
      if (recentResets >= MAX_HALT_RESETS_PER_HOUR)
        return { ok: false, reason: `halt reset rate limit: ${recentResets} signed resets in the last logical hour (max ${MAX_HALT_RESETS_PER_HOUR}); repeated halts need investigation, named-human path remains available` };
      l.adminNonces.add(nonceKey);
      l.resetTimes.push(now);
      const reason = l.halt.reason;
      l.halt = null;
      l.autoAllowTimes = []; l.refusalTimes = []; l.newRecipientEvents = [];
      this.#appendReceipt({ kind: "halt_reset", at: now, agentId: this.#envelope.doc.agentId,
        callId: null, verdict: "reset", tier: 4, reasonCode: "halt_reset",
        payloadHash: hashJson(doc), snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
      return { ok: true, reason: `halt cleared by signed reset (was: ${reason}); budget/revocations unchanged` };
    } catch (e) { return { ok: false, reason: `halt reset malformed: ${errorText(e)}` }; }
  }
  get haltId(): string | null { this.#syncRead(); return this.#ledger.halt?.haltId ?? null; }

  /** Issuer-signed engine clock recovery (Round 2): past an
   * idle-longer-than-skew future-clock halt. Target must advance the
   * high-water mark; refill over the recovered span is normal decay
   * capped at capacity; nonce single-use; receipted. */
  recoverClock(envIn: Signed<ClockRecoveryDoc>): { ok: boolean; reason: string } {
    return this.#withStore(() => {
      const l = this.#ledger;
      try {
        if (this.#childEnvelopeHash !== null)
          return { ok: false, reason: "clock recovery is a root-envelope act" };
        const snap = snapshotFreeze(envIn);
        const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.clockRecovery, "clock recovery");
        if (problem) return { ok: false, reason: problem };
        const doc = snap.doc;
        const strict = strictKeys(doc, ["v","issuer","policyHash","envelopeHash",
          "targetMs","nonce","issuedAt","expiresAt"], "clock recovery doc");
        if (strict) return { ok: false, reason: strict };
        if (doc.v !== 1 || doc.issuer !== this.#policy.doc.issuer ||
            doc.policyHash !== this.#policy.policyHash ||
            doc.envelopeHash !== this.#envelope.envelopeHash)
          return { ok: false, reason: "clock recovery bound to a different issuer/policy/envelope" };
        if (snap.signer !== doc.issuer ||
            snap.publicKeyHex !== this.#policy.issuerPublicKeyHex ||
            !verifyDoc(this.#policy.issuerPublicKeyHex, AUTO_DOMAINS.clockRecovery, doc, snap.signatureHex))
          return { ok: false, reason: "clock recovery signature does not verify for the issuer" };
        if (!isCleanString(doc.nonce) || !Number.isSafeInteger(doc.targetMs) ||
            !Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
            doc.expiresAt <= doc.issuedAt || doc.targetMs < doc.issuedAt ||
            doc.targetMs > doc.expiresAt)
          return { ok: false, reason: "clock recovery doc malformed or target outside its validity window" };
        if (doc.targetMs <= l.highWaterMs)
          return { ok: false, reason: "clock recovery target does not advance the high-water mark (rollback refused)" };
        const nonceKey = `clock-recovery:${doc.nonce}`;
        if (l.adminNonces.has(nonceKey)) return { ok: false, reason: "clock recovery nonce replay" };
        l.adminNonces.add(nonceKey);
        l.highWaterMs = doc.targetMs;
        this.#applyRefill(doc.targetMs);
        this.#sweepChildren(doc.targetMs);
        this.#appendReceipt({ kind: "clock_recovery", at: doc.targetMs,
          agentId: this.#envelope.doc.agentId, callId: null, verdict: "recover",
          tier: 4, reasonCode: "clock_recovery", payloadHash: hashJson(doc),
          snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
        return { ok: true, reason: `engine clock recovered to ${doc.targetMs} by issuer-signed doc; refill capped at capacity` };
      } catch (e) { return { ok: false, reason: `clock recovery malformed: ${errorText(e)}` }; }
    });
  }

  /** Install a successor envelope on the live ledger (same policy/agent).
   * Epoch must increase. Widening requires the signed ack; narrowing is
   * auto-accepted. A higher-epoch install is the ONLY un-revoke for an
   * envelope/agent revocation recorded at a lower epoch; capability
   * revocations persist. Budget available is clamped to the new capacity
   * (installing a smaller envelope cannot mint budget; a larger capacity
   * does not top up available beyond refill). */
  installEnvelope(next: CompiledEnvelope,
    ack?: Signed<AutonomousWideningAckDoc>): { ok: boolean; reason: string } {
    try { return this.#withStore(() => this.#installEnvelope(next, ack)); }
    catch (e) { return { ok: false, reason: `install refused: ${errorText(e)}` }; }
  }
  #installEnvelope(next: CompiledEnvelope,
    ack?: Signed<AutonomousWideningAckDoc>): { ok: boolean; reason: string } {
    const l = this.#ledger;
    if (this.#childEnvelopeHash !== null)
      return { ok: false, reason: "a delegated child envelope cannot be installed over; revoke the delegation and re-delegate (child install would clamp the shared ledger)" };
    const now = this.#effectiveNow(true);
    this.#applyRefill(now);
    this.#sweepChildren(now);
    if (next.doc.budget.capacityMilli < l.reservedMilli)
      return { ok: false, reason: `successor capacity ${next.doc.budget.capacityMilli} is below live child reservations ${l.reservedMilli}; install refused (reservations are promises against the root budget)` };
    if (next.doc.policyHash !== this.#policy.policyHash)
      return { ok: false, reason: "successor envelope bound to a different policy; use compileAutonomousPolicyUpdate + successor gate" };
    if (next.doc.agentId !== this.#envelope.doc.agentId)
      return { ok: false, reason: "successor envelope agent differs; agent change is not an install" };
    if (next.doc.epoch <= this.#envelope.doc.epoch)
      return { ok: false, reason: `successor epoch ${next.doc.epoch} does not exceed live epoch ${this.#envelope.doc.epoch} (rollback refused)` };
    if (now < next.doc.issuedAt || now > next.doc.expiresAt)
      return { ok: false, reason: "successor envelope is expired/not yet valid at logical time; install refused (stale successor cannot un-revoke)" };
    const diff = diffAutonomousEnvelope(this.#envelope.doc, next.doc);
    if (diff.widening.length > 0) {
      if (!ack) return { ok: false,
        reason: `envelope install widens authority without signed acknowledgement: ${diff.widening.join("; ")}` };
      const problem = wideningAckProblem(ack, {
        issuer: this.#policy.doc.issuer, issuerPublicKeyHex: this.#policy.issuerPublicKeyHex,
        oldPolicyHash: this.#policy.policyHash, newPolicyHash: this.#policy.policyHash,
        oldEnvelopeHash: this.#envelope.envelopeHash, newEnvelopeHash: next.envelopeHash,
        widening: diff.widening });
      if (problem) return { ok: false, reason: `widening ack refused: ${problem}` };
    }
    const oldHash = this.#envelope.envelopeHash;
    this.#envelope = next;
    l.rootPolicyHash = this.#policy.policyHash;
    l.rootEnvelopeHash = next.envelopeHash;
    l.rootEpoch = next.doc.epoch;
    l.rootEnvelopeDoc = next.doc;
    l.rootPolicyDoc = structuredClone(this.#policy.doc);
    l.availableMilli = Math.min(l.availableMilli, next.doc.budget.capacityMilli);
    for (const [agentId, epoch] of [...l.revokedAgents])
      if (epoch < next.doc.epoch && agentId === next.doc.agentId) l.revokedAgents.delete(agentId);
    this.#appendReceipt({ kind: "envelope_install", at: now, agentId: next.doc.agentId,
      callId: null, verdict: "install", tier: 4, reasonCode: "envelope_install",
      payloadHash: hashJson({ oldHash, newHash: next.envelopeHash }),
      snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
    return { ok: true, reason: `envelope epoch ${next.doc.epoch} installed (${diff.widening.length} widening acked, ${diff.narrowing.length} narrowing)` };
  }

  /* ---- delegation: attenuation only, shared ledger, no double-spend ---- */
  delegate(envIn: Signed<DelegationDoc>):
    { ok: boolean; reason: string; gateway?: AutonomousGateway } {
    return this.#withStore(() => this.#delegate(envIn));
  }
  #delegate(envIn: Signed<DelegationDoc>):
    { ok: boolean; reason: string; gateway?: AutonomousGateway } {
    const l = this.#ledger;
    try {
      const snap = snapshotFreeze(envIn);
      const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.delegation, "delegation");
      if (problem) return { ok: false, reason: problem };
      const doc = snap.doc;
      const strict = strictKeys(doc, ["v","parentEnvelopeHash","parentAgentId","childAgentId",
        "policyHash","epoch","actions","autoTierCeiling","budgetShareMilli","issuedAt",
        "expiresAt","nonce"], "delegation doc");
      if (strict) return { ok: false, reason: strict };
      const parent = this.#envelope.doc;
      if (doc.v !== 1 || doc.parentEnvelopeHash !== this.#envelope.envelopeHash ||
          doc.parentAgentId !== parent.agentId || doc.policyHash !== this.#policy.policyHash)
        return { ok: false, reason: "delegation does not name the live parent envelope/agent/policy" };
      const parentAgent = this.#policy.agentsById.get(parent.agentId);
      if (!parentAgent || snap.signer !== parent.agentId ||
          snap.publicKeyHex !== parentAgent.publicKeyHex ||
          !verifyDoc(parentAgent.publicKeyHex, AUTO_DOMAINS.delegation, doc, snap.signatureHex))
        return { ok: false, reason: "delegation must be signed by the parent agent session key" };
      const childAgent = this.#policy.agentsById.get(doc.childAgentId);
      if (!childAgent || childAgent.revoked || doc.childAgentId === parent.agentId)
        return { ok: false, reason: "child agent is not a registered non-revoked agent distinct from the parent" };
      const ancestorCount = (this.#envelope.ancestorEnvelopeHashes ?? []).length;
      const effectiveDepth = Math.min(this.#envelope.delegationDepthRemaining,
        this.#rootDoc().maxDelegationDepth - ancestorCount);
      if (effectiveDepth <= 0)
        return { ok: false, reason: "delegation depth exhausted (root envelope bound applies after successor narrowing); sub-agent delegation refused" };
      if (doc.autoTierCeiling !== 0 && doc.autoTierCeiling !== 1 && doc.autoTierCeiling !== 2)
        return { ok: false, reason: "child autoTierCeiling >= 3 rejected (Article Zero)" };
      if (doc.autoTierCeiling > parent.autoTierCeiling)
        return { ok: false, reason: "delegation widens tier ceiling; attenuation only" };
      if (!Array.isArray(doc.actions) || doc.actions.length === 0 ||
          new Set(doc.actions).size !== doc.actions.length ||
          doc.actions.some((a) => !parent.actions.includes(a)))
        return { ok: false, reason: "delegation widens action set; attenuation only" };
      if (doc.epoch !== parent.epoch)
        return { ok: false, reason: `delegation epoch ${doc.epoch} does not equal parent epoch ${parent.epoch}; epoch spoofing refused (receipts/tokens carry the parent epoch)` };
      const now = this.#effectiveNow(true);
      this.#applyRefill(now);
      this.#sweepChildren(now);
      this.#expireHaltIfDue(now);
      if (l.halt)
        return { ok: false, reason: "autonomous mode halted; delegation refused until signed reset" };
      if (l.revokedEnvelopeHashes.has(this.#envelope.envelopeHash) ||
          (this.#envelope.ancestorEnvelopeHashes ?? [])
            .some((h) => l.revokedEnvelopeHashes.has(h)))
        return { ok: false, reason: "parent envelope (or ancestor) revoked; delegation refused, revocation cascades" };
      if (l.revokedAgents.has(parent.agentId) || l.revokedAgents.has(doc.childAgentId) ||
          (this.#envelope.ancestorAgentIds ?? []).some((a) => l.revokedAgents.has(a)))
        return { ok: false, reason: "parent, ancestor, or child agent is revoked; delegation refused" };
      if (!isCleanString(doc.nonce) || !Number.isSafeInteger(doc.issuedAt) ||
          !Number.isSafeInteger(doc.expiresAt) || doc.expiresAt <= doc.issuedAt ||
          doc.issuedAt < parent.issuedAt ||
          doc.expiresAt > parent.expiresAt || now < doc.issuedAt || now > doc.expiresAt)
        return { ok: false, reason: "delegation widens expiry or is expired/future; attenuation only" };
      if (!Number.isSafeInteger(doc.budgetShareMilli) || doc.budgetShareMilli <= 0)
        return { ok: false, reason: "budget share must be a positive safe integer" };
      // Share source (Round 2): root delegates from unreserved remaining;
      // a child delegates ONLY from its own remaining share (transfer:
      // parent entry share decreases by the grandchild share, reserved
      // total unchanged). Round 1 let a child allocate root unreserved
      // beyond its share, starving the parent and widening attenuation.
      const parentEntry = this.#child();
      if (parentEntry) {
        if (parentEntry.released)
          return { ok: false, reason: "delegating child reservation already released (expired/revoked)" };
        if (doc.budgetShareMilli > parentEntry.shareRemainingMilli)
          return { ok: false, reason: `budget share ${doc.budgetShareMilli} exceeds delegating child share remaining ${parentEntry.shareRemainingMilli}; sub-delegation only attenuates its own share` };
      } else {
        const unreserved = l.availableMilli - l.reservedMilli;
        if (doc.budgetShareMilli > unreserved)
          return { ok: false, reason: `budget share ${doc.budgetShareMilli} exceeds parent unreserved remaining ${unreserved}; ` +
            "sum of child shares cannot exceed parent remaining (no double-spend of risk budget)" };
      }
      const nonceKey = `delegate:${doc.nonce}`;
      if (l.adminNonces.has(nonceKey)) return { ok: false, reason: "delegation nonce replay" };
      l.adminNonces.add(nonceKey);
      const childDoc: AutonomousEnvelopeDoc = {
        ...parent, askFirstAutoGranted: false,
        agentId: doc.childAgentId, epoch: doc.epoch,
        issuedAt: doc.issuedAt, expiresAt: doc.expiresAt,
        autoTierCeiling: doc.autoTierCeiling, actions: [...doc.actions],
        maxDelegationDepth: effectiveDepth - 1,
      };
      delete childDoc.askFirstAutoMaxAmount; // grant bound never inherited
      const ancestorEnvelopeHashes = [
        ...(this.#envelope.ancestorEnvelopeHashes ?? []), this.#envelope.envelopeHash];
      const ancestorAgentIds = [
        ...(this.#envelope.ancestorAgentIds ?? []), parent.agentId];
      const childEnvelope: CompiledEnvelope = Object.freeze({
        doc: childDoc, envelopeHash: hashJson({ delegation: doc }),
        warnings: Object.freeze([]), parentEnvelopeHash: this.#envelope.envelopeHash,
        delegationDepthRemaining: effectiveDepth - 1,
        ancestorEnvelopeHashes: Object.freeze(ancestorEnvelopeHashes),
        ancestorAgentIds: Object.freeze(ancestorAgentIds),
      });
      const entry: ChildEntry = { childAgentId: doc.childAgentId,
        envelopeHash: childEnvelope.envelopeHash,
        shareRemainingMilli: doc.budgetShareMilli, expiresAt: doc.expiresAt,
        released: false,
        parentEntryHash: parentEntry ? parentEntry.envelopeHash : null,
        ancestorEnvelopeHashes, ancestorAgentIds,
        doc: structuredClone(childDoc),
        delegationDepthRemaining: childEnvelope.delegationDepthRemaining,
        delegationDoc: structuredClone(doc) };
      // Pass 2: amount-spike baseline is inherited, not reset. A fresh
      // child agent previously had an empty baseline, so its first
      // action could spike past the parent median with no halt.
      // Known-recipient novelty stays per-agent (conservative debit).
      for (const [key, amounts] of [...l.amountBaseline]) {
        const [agentId, action] = key.split(/:(.*)/s).filter(Boolean);
        if (agentId !== parent.agentId) continue;
        const childKey = `${doc.childAgentId}:${action}`;
        if (!l.amountBaseline.get(childKey)?.length)
          l.amountBaseline.set(childKey, [...amounts].slice(-20));
      }
      l.children.push(entry);
      if (parentEntry) parentEntry.shareRemainingMilli -= doc.budgetShareMilli;
      else l.reservedMilli += doc.budgetShareMilli;
      this.#appendReceipt({ kind: "delegation", at: now, agentId: parent.agentId,
        callId: null, verdict: "delegate", tier: 4, reasonCode: "delegation",
        payloadHash: hashJson(doc), snapshotHash: null, debitMilli: 0, gateReceiptHash: null });
      const gateway = new AutonomousGateway(this.#gate, childEnvelope,
        { now: this.#nowFn, checkerKey: this.#checkerKey },
        { token: LEDGER_TOKEN, ledger: l, executor: this.#executor,
          childEnvelopeHash: childEnvelope.envelopeHash, store: this.#store, storeKey: this.#storeKey,
          ledgerBinding: this.#ledgerBinding });
      return { ok: true, reason: `delegated ${doc.budgetShareMilli} milli-points share to ${doc.childAgentId} (reserved in shared ledger)`, gateway };
    } catch (e) { return { ok: false, reason: `delegation malformed: ${errorText(e)}` }; }
  }

  /** Resume a delegated child gateway from the (possibly reloaded)
   * ledger after a restart. The entry must be live: not released, not
   * expired at logical time, no ancestor/agent revocation. The resumed
   * gateway shares this ledger/store/executor exactly like the original. */
  resumeDelegatedChild(envelopeHash: string):
    { ok: boolean; reason: string; gateway?: AutonomousGateway } {
    return this.#withStore(() => {
      const l = this.#ledger;
      const now = this.#effectiveNow(true);
      this.#sweepChildren(now);
      const entry = l.children.find((c) => c.envelopeHash === envelopeHash);
      if (!entry) return { ok: false, reason: "no delegation entry with that envelope hash" };
      if (entry.released || now > entry.expiresAt)
        return { ok: false, reason: "delegation entry released/expired; cannot resume" };
      // Pass 2: authority derives from the persisted signed delegation
      // doc (hash-bound to the entry hash) plus the parent-entry chain,
      // never from the unsigned entry doc/ancestor lists. A rewritten
      // entry cannot erase ancestors, spoof epoch, or inflate depth.
      const dd = entry.delegationDoc;
      if (!dd)
        return { ok: false, reason: "delegation entry predates signed-delegation persistence; cannot resume (re-delegate under the current build)" };
      if (hashJson({ delegation: dd }) !== entry.envelopeHash ||
          dd.childAgentId !== entry.childAgentId || dd.expiresAt !== entry.expiresAt ||
          dd.policyHash !== l.rootPolicyHash ||
          entry.shareRemainingMilli > dd.budgetShareMilli)
        return { ok: false, reason: "delegation entry does not bind its signed delegation doc (stored entry rewritten); cannot resume" };
      const ancestorEnvelopeHashes: string[] = [];
      const ancestorAgentIds: string[] = [];
      let cursor: ChildEntry = entry;
      const seen = new Set<string>([entry.envelopeHash]);
      for (;;) {
        const cdd = cursor.delegationDoc;
        if (!cdd) return { ok: false, reason: "delegation ancestor entry predates signed-delegation persistence; cannot resume" };
        ancestorEnvelopeHashes.unshift(cdd.parentEnvelopeHash);
        ancestorAgentIds.unshift(cdd.parentAgentId);
        if (cursor.parentEntryHash === null) {
          if (cdd.parentEnvelopeHash !== l.rootEnvelopeHash &&
              !l.revokedEnvelopeHashes.has(cdd.parentEnvelopeHash))
            return { ok: false, reason: "delegation chain does not root at the current root envelope (stored entry rewritten or root superseded past this delegation); cannot resume" };
          if (cdd.parentAgentId !== l.rootAgentId)
            return { ok: false, reason: "delegation chain root agent mismatch (stored entry rewritten); cannot resume" };
          break;
        }
        const parentEntry = l.children.find((c) => c.envelopeHash === cursor.parentEntryHash);
        if (!parentEntry || seen.has(parentEntry.envelopeHash) ||
            cdd.parentEnvelopeHash !== parentEntry.envelopeHash ||
            cdd.parentAgentId !== parentEntry.childAgentId)
          return { ok: false, reason: "delegation ancestor chain broken/cyclic (stored entry rewritten); cannot resume" };
        seen.add(parentEntry.envelopeHash);
        cursor = parentEntry;
      }
      if (l.revokedAgents.has(entry.childAgentId) ||
          ancestorAgentIds.some((a) => l.revokedAgents.has(a)) ||
          l.revokedEnvelopeHashes.has(entry.envelopeHash) ||
          ancestorEnvelopeHashes.some((h) => l.revokedEnvelopeHashes.has(h)))
        return { ok: false, reason: "delegation subtree revoked; cannot resume" };
      const rootDoc = this.#rootDoc();
      if (dd.autoTierCeiling > rootDoc.autoTierCeiling ||
          dd.actions.some((a) => !rootDoc.actions.includes(a)) ||
          dd.expiresAt > rootDoc.expiresAt || now > dd.expiresAt || now < dd.issuedAt)
        return { ok: false, reason: "delegation exceeds current root envelope bound (successor narrowing); cannot resume" };
      const depthRemaining = Math.max(0, Math.min(entry.delegationDepthRemaining,
        rootDoc.maxDelegationDepth - ancestorEnvelopeHashes.length));
      const childDoc: AutonomousEnvelopeDoc = {
        ...structuredClone(rootDoc), askFirstAutoGranted: false,
        agentId: dd.childAgentId, epoch: dd.epoch,
        issuedAt: dd.issuedAt, expiresAt: dd.expiresAt,
        autoTierCeiling: dd.autoTierCeiling, actions: [...dd.actions],
        maxDelegationDepth: depthRemaining,
      };
      delete childDoc.askFirstAutoMaxAmount;
      const childEnvelope: CompiledEnvelope = Object.freeze({
        doc: childDoc, envelopeHash: entry.envelopeHash,
        warnings: Object.freeze([]),
        parentEnvelopeHash: dd.parentEnvelopeHash,
        delegationDepthRemaining: depthRemaining,
        ancestorEnvelopeHashes: Object.freeze(ancestorEnvelopeHashes),
        ancestorAgentIds: Object.freeze(ancestorAgentIds),
      });
      const gateway = new AutonomousGateway(this.#gate, childEnvelope,
        { now: this.#nowFn, checkerKey: this.#checkerKey },
        { token: LEDGER_TOKEN, ledger: l, executor: this.#executor,
          childEnvelopeHash: entry.envelopeHash, store: this.#store,
          storeKey: this.#storeKey, ledgerBinding: this.#ledgerBinding });
      return { ok: true, reason: `resumed delegated child ${entry.childAgentId} with ${entry.shareRemainingMilli} milli-points share remaining`, gateway };
    });
  }

  /* ---- receipt anchor pin ---- */
  makeAnchor(): Signed<AnchorDoc> {
    return this.#withStore(() => this.#makeAnchor());
  }
  #makeAnchor(): Signed<AnchorDoc> {
    const l = this.#ledger;
    if (this.#childEnvelopeHash !== null)
      throw new AutonomousError("anchor pin is a root-envelope act; a delegated child cannot anchor the shared log under its own envelope hash");
    const now = this.#effectiveNow(true);
    this.#applyRefill(now);
    const doc: AnchorDoc = {
      v: 1, policyHash: this.#policy.policyHash,
      envelopeHash: this.#envelope.envelopeHash, epoch: this.#envelope.doc.epoch,
      anchorSeq: ++l.anchorSeq,
      receiptCount: l.prunedReceiptCount + l.receipts.length,
      headHash: l.receipts.length ? l.receipts[l.receipts.length - 1].receiptHash
        : l.prunedHeadHash,
      budgetStateHash: hashJson({ availableMilli: l.availableMilli,
        reservedMilli: l.reservedMilli, halted: l.halt !== null,
        epoch: this.#envelope.doc.epoch, at: now }),
      issuedAt: now, ledgerCounter: l.counter,
      totalDebitMilli: l.prunedTotalDebitMilli +
        l.receipts.reduce((sum, r) => sum + r.debitMilli, 0),
      budgetAvailableMilli: l.receipts.length
        ? l.receipts[l.receipts.length - 1].budgetAvailableMilli
        : (l.prunedBudgetAvailableMilli ?? l.availableMilli),
    };
    return signed(this.#checkerKey, AUTO_DOMAINS.anchor, doc);
  }

  /** Round 3 safe pruning: drop receipts strictly below a verified
   * anchor pin's receiptCount, keeping a checkpoint (count, head hash,
   * total debit, budget available, refill remainder) that the retained
   * log chains from and the offline verifier validates against the
   * same pin. Pruning beyond the pin, under a forged/wrong pin, or
   * from a child gateway is refused. Burns/spend/revocations are not
   * touched: a pruned callId still replays-refuses. The pin itself
   * must be stored where the log writer cannot rewrite it — pruning
   * makes that fence load-bearing, it does not remove it. */
  pruneReceiptsBelowAnchor(pin: Signed<AnchorDoc>):
    { ok: boolean; reason: string; pruned?: number; checkpoint?: ReceiptCheckpoint } {
    return this.#withStore(() => {
      const l = this.#ledger;
      if (this.#childEnvelopeHash !== null)
        return { ok: false, reason: "receipt pruning is a root-envelope act; a delegated child cannot prune the shared log" };
      let snap: Signed<AnchorDoc>;
      try { snap = snapshotFreeze(pin); }
      catch (e) { return { ok: false, reason: `anchor pin malformed: ${errorText(e)}` }; }
      const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.anchor, "anchor pin");
      if (problem) return { ok: false, reason: problem };
      const doc = snap.doc;
      if (snap.publicKeyHex !== this.#policy.doc.checkerPublicKeyHex ||
          !verifyDoc(this.#policy.doc.checkerPublicKeyHex, AUTO_DOMAINS.anchor, doc, snap.signatureHex))
        return { ok: false, reason: "anchor pin signature does not verify for the checker key; pruning refused" };
      if (doc.policyHash !== this.#policy.policyHash)
        return { ok: false, reason: "anchor pin bound to a different policy; pruning refused" };
      const total = l.prunedReceiptCount + l.receipts.length;
      if (!Number.isSafeInteger(doc.receiptCount) || doc.receiptCount < 0 ||
          doc.receiptCount > total)
        return { ok: false, reason: `anchor pin receiptCount ${doc.receiptCount} exceeds the log (${total}); pruning beyond the pin refused` };
      if (doc.receiptCount <= l.prunedReceiptCount)
        return { ok: false, reason: `anchor pin at ${doc.receiptCount} is at/below the existing checkpoint ${l.prunedReceiptCount}; nothing to prune` };
      const cut = doc.receiptCount - l.prunedReceiptCount; // receipts to drop
      const lastDropped = l.receipts[cut - 1];
      if (!lastDropped || lastDropped.receiptHash !== doc.headHash)
        return { ok: false, reason: "anchor pin headHash does not match the receipt at the pinned count (fork/rewrite); pruning refused" };
      const dropped = l.receipts.slice(0, cut);
      const droppedDebit = dropped.reduce((sum, r) => sum + r.debitMilli, 0);
      if (doc.totalDebitMilli === undefined || doc.budgetAvailableMilli === undefined)
        return { ok: false, reason: "anchor pin predates totalDebitMilli/budgetAvailableMilli binding (old pin); pruning refused because the checkpoint would be unbound — make a fresh anchor and prune below it" };
      if (doc.totalDebitMilli !== l.prunedTotalDebitMilli + droppedDebit)
        return { ok: false, reason: "anchor pin totalDebitMilli does not match the pinned prefix debit; pruning refused" };
      if (doc.budgetAvailableMilli !== lastDropped.budgetAvailableMilli)
        return { ok: false, reason: "anchor pin budgetAvailableMilli does not match the head receipt at the pinned count; pruning refused" };
      l.prunedTotalDebitMilli += droppedDebit;
      l.prunedBudgetAvailableMilli = lastDropped.budgetAvailableMilli;
      l.prunedAt = lastDropped.lastRefillAt ?? lastDropped.at;
      l.prunedRefillRemainderMilli = lastDropped.refillRemainderMilli ?? 0;
      l.prunedHeadHash = lastDropped.receiptHash;
      l.prunedReceiptCount = doc.receiptCount;
      l.receipts = l.receipts.slice(cut);
      return { ok: true, pruned: cut,
        reason: `pruned ${cut} receipts below anchor pin count ${doc.receiptCount}; checkpoint retained, burns untouched`,
        checkpoint: { receiptCount: l.prunedReceiptCount, headHash: l.prunedHeadHash,
          totalDebitMilli: l.prunedTotalDebitMilli,
          budgetAvailableMilli: l.prunedBudgetAvailableMilli,
          at: l.prunedAt, refillRemainderMilli: l.prunedRefillRemainderMilli } };
    });
  }
}

/* ---- Offline autonomous receipt verifier (Round 2) ---- */
export interface AutoLogCheck {
  ok: boolean; problems: string[]; receiptCount: number; headHash: string;
  /** Non-fatal trust labels: what this check does NOT prove (no pin =>
   * tail truncation undetectable; checkpoint fields store-trusted). */
  warnings: string[];
  /** Sum of debitMilli over all decision receipts, recomputed offline. */
  totalDebitMilli: number;
  /** budgetAvailableMilli on the last receipt, or null for an empty log. */
  finalBudgetAvailableMilli: number | null;
}
/** Independently verify an autonomous receipt log offline: contiguous
 * seq, prevHash chain, receiptHash recomputation, checker signatures,
 * non-negative debits, epoch never decreases, and budget accounting.
 * With budget params supplied, available-after is recomputed exactly
 * per epoch segment (refill over receipt timestamps, capped at
 * capacity; an envelope_install receipt starts a new segment because
 * the new capacity is not in the receipt). Without params, the check
 * is that available never rises by more than refill could explain is
 * NOT claimed — only debit sum and chain integrity are. An anchor pin,
 * when supplied, is checked with verifyAnchorPin (truncation / fork /
 * stale) and its ledgerCounter against expectedLedgerCounter when given.
 * Missing, forged, or reordered receipts break seq/prevHash/hash. */
export function verifyAutonomousReceipts(receiptsIn: AutoReceipt[],
  opts: { checkerPublicKeyHex: string;
    anchorPin?: Signed<AnchorDoc>; now?: number; maxAgeMs?: number;
    maxLagReceipts?: number; expectedLedgerCounter?: number;
    expectedBudgetStateHash?: string;
    expectedPolicyHash?: string; expectedEnvelopeHash?: string;
    budget?: { capacityMilli: number; refillMilliPerSecond: number;
      initialAvailableMilli: number };
    /** Round 3 pruning checkpoint the retained log chains from. */
    checkpoint?: ReceiptCheckpoint }): AutoLogCheck {
  try { return verifyAutonomousReceiptsInner(receiptsIn, opts); }
  catch (e) { return { ok: false,
    problems: [`receipt log verification failed closed: ${errorText(e)}`],
    warnings: [], receiptCount: 0, headHash: "0".repeat(64), totalDebitMilli: 0,
    finalBudgetAvailableMilli: null }; }
}
function verifyAutonomousReceiptsInner(receiptsIn: AutoReceipt[],
  opts: Parameters<typeof verifyAutonomousReceipts>[1]): AutoLogCheck {
  if (!opts || typeof opts !== "object")
    return { ok: false, problems: ["verifier opts missing/malformed"], warnings: [],
      receiptCount: 0, headHash: "0".repeat(64), totalDebitMilli: 0,
      finalBudgetAvailableMilli: null };
  const problems: string[] = [];
  let receipts: AutoReceipt[] = [];
  try { receipts = snapshotFreeze(receiptsIn) as AutoReceipt[]; }
  catch (e) { return { ok: false, problems: [`receipt log malformed: ${errorText(e)}`],
    warnings: [], receiptCount: 0, headHash: "0".repeat(64), totalDebitMilli: 0,
    finalBudgetAvailableMilli: null }; }
  if (!Array.isArray(receipts))
    return { ok: false, problems: ["receipt log is not a list"], warnings: [],
      receiptCount: 0, headHash: "0".repeat(64), totalDebitMilli: 0,
      finalBudgetAvailableMilli: null };
  const warnings: string[] = [];
  for (const [name, v] of [["now", opts.now], ["maxAgeMs", opts.maxAgeMs],
      ["maxLagReceipts", opts.maxLagReceipts],
      ["expectedLedgerCounter", opts.expectedLedgerCounter]] as const)
    if (v !== undefined && (!Number.isSafeInteger(v) || v < 0))
      problems.push(`verifier opt ${name} malformed (must be a non-negative safe integer)`);
  if (opts.budget !== undefined &&
      (!Number.isSafeInteger(opts.budget.capacityMilli) || opts.budget.capacityMilli < 0 ||
       !Number.isSafeInteger(opts.budget.refillMilliPerSecond) || opts.budget.refillMilliPerSecond < 0 ||
       !Number.isSafeInteger(opts.budget.initialAvailableMilli) || opts.budget.initialAvailableMilli < 0))
    problems.push("verifier budget params malformed (capacity/refill/initial must be non-negative safe integers)");
  if (!opts.anchorPin)
    warnings.push("no anchor pin supplied: tail truncation and whole-log rollback are undetectable; a genuine prefix verifies");
  if (opts.checkpoint && !opts.anchorPin)
    warnings.push("pruning checkpoint supplied without an anchor pin: checkpoint count/head/totalDebit/budget are trusted unsigned store state, not verified");
  if (!opts.budget)
    warnings.push("no budget params supplied: budgetAvailableMilli sequence is NOT recomputed; only chain/signatures/debit sum/kind-tier consistency are checked");
  if (opts.checkpoint?.budgetAvailableMilli !== undefined &&
      opts.checkpoint.budgetAvailableMilli !== null && opts.budget &&
      opts.checkpoint.budgetAvailableMilli > opts.budget.capacityMilli)
    problems.push("pruning checkpoint budgetAvailableMilli exceeds budget capacity (forged checkpoint)");
  if (opts.checkpoint &&
      (!Number.isSafeInteger(opts.checkpoint.receiptCount) ||
       opts.checkpoint.receiptCount < 0 || !isHex64(opts.checkpoint.headHash) ||
       !Number.isSafeInteger(opts.checkpoint.totalDebitMilli) ||
       opts.checkpoint.totalDebitMilli < 0 ||
       !(opts.checkpoint.budgetAvailableMilli === null ||
         (Number.isSafeInteger(opts.checkpoint.budgetAvailableMilli) &&
          opts.checkpoint.budgetAvailableMilli >= 0)) ||
       !(opts.checkpoint.at === null ||
         (Number.isSafeInteger(opts.checkpoint.at) && opts.checkpoint.at >= 0)) ||
       !Number.isSafeInteger(opts.checkpoint.refillRemainderMilli) ||
       opts.checkpoint.refillRemainderMilli < 0 ||
       opts.checkpoint.refillRemainderMilli > 999))
    problems.push("pruning checkpoint fields malformed (count/head/totalDebit/budget/at/remainder grammar; remainder is milli-point-ms < 1000)");
  if (opts.checkpoint?.at !== null && opts.checkpoint?.at !== undefined &&
      receipts.length > 0 && Number.isSafeInteger(receipts[0]?.at) &&
      opts.checkpoint.at > receipts[0].at)
    problems.push("pruning checkpoint at is after the first retained receipt (forged checkpoint time)");
  if (opts.checkpoint?.at !== null && opts.checkpoint?.at !== undefined &&
      opts.now !== undefined && opts.checkpoint.at > opts.now)
    problems.push("pruning checkpoint at is in the future at verification time");
  const base = opts.checkpoint?.receiptCount ?? 0;
  let prev = opts.checkpoint?.headHash ?? "0".repeat(64);
  let totalDebitMilli = opts.checkpoint?.totalDebitMilli ?? 0;
  let prevEpoch = 0;
  let prevAt: number | null = null;
  let legacyAutoWarned = false;
  let segmentAvailable: number | null = opts.checkpoint?.budgetAvailableMilli ??
    opts.budget?.initialAvailableMilli ?? null;
  // Refill spans measure between lastRefillAt points (Round 3 receipt
  // field), with the exact remainder carried from the previous
  // receipt/checkpoint — install segments no longer guess remainder 0.
  let segmentLastAt: number | null = opts.checkpoint?.at ?? null;
  let segmentRemainder = opts.checkpoint?.refillRemainderMilli ?? 0;
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (!r || typeof r !== "object") { problems.push(`receipt ${base + i}: not an object`); break; }
    if (r.seq !== base + i) {
      problems.push(`receipt ${base + i}: seq ${r.seq} breaks contiguity (missing/reordered receipt)`);
      break;
    }
    if (r.prevHash !== prev) {
      problems.push(`receipt ${base + i}: prevHash breaks the chain (missing/forged/reordered receipt)`);
      break;
    }
    const { receiptHash, signatureHex, ...unsigned } = r;
    if (hashJson(unsigned) !== receiptHash) {
      problems.push(`receipt ${base + i}: receiptHash does not recompute (tampered)`);
      break;
    }
    if (!verifyDoc(opts.checkerPublicKeyHex, AUTO_DOMAINS.receipt,
        { ...unsigned, receiptHash }, signatureHex)) {
      problems.push(`receipt ${base + i}: signature does not verify for the pinned checker key (forged)`);
      break;
    }
    if (!Number.isSafeInteger(r.debitMilli) || r.debitMilli < 0 ||
        !Number.isSafeInteger(r.budgetAvailableMilli) || r.budgetAvailableMilli < 0) {
      problems.push(`receipt ${base + i}: debit/budget fields malformed or negative`);
      break;
    }
    if (r.epoch < prevEpoch) {
      problems.push(`receipt ${base + i}: epoch decreased ${prevEpoch} -> ${r.epoch}`);
      break;
    }
    // Pass 2 kind/tier/verdict/envelope consistency: a checker-signed
    // receipt that contradicts the engine's own receipt grammar is
    // refused even though its signature verifies (buggy/compromised
    // signer, transplanted log). Payload stays hash-only, so action
    // semantics are not claimed.
    const consistency = ((): string | null => {
      const kinds: Record<string, string[]> = {
        decision: ["allow","refuse","escalate","halt_unknown"],
        halt: ["halt_unknown"], revocation: ["revoke"], halt_reset: ["reset"],
        delegation: ["delegate"], envelope_install: ["install"],
        clock_recovery: ["recover"] };
      if (r.v !== 1) return "receipt version is not 1";
      if (!kinds[r.kind]) return `unknown receipt kind ${String(r.kind)}`;
      if (!kinds[r.kind].includes(r.verdict))
        return `kind ${r.kind} cannot carry verdict ${String(r.verdict)}`;
      if (!Number.isSafeInteger(r.tier) || r.tier < 0 || r.tier > 4)
        return `tier ${String(r.tier)} out of range`;
      if (!Number.isSafeInteger(r.epoch) || r.epoch < 1) return "epoch malformed";
      if (!isHex64(r.envelopeHash)) return "envelopeHash malformed";
      if (!isCleanString(r.agentId)) return "agentId malformed";
      if (!Number.isSafeInteger(r.at) || r.at < 0) return "at malformed";
      if (r.refillRemainderMilli !== undefined &&
          (!Number.isSafeInteger(r.refillRemainderMilli) ||
           r.refillRemainderMilli < 0 || r.refillRemainderMilli > 999))
        return "refillRemainderMilli malformed (milli-point-ms < 1000)";
      if (r.lastRefillAt !== undefined &&
          (!Number.isSafeInteger(r.lastRefillAt) || r.lastRefillAt < 0 ||
           r.lastRefillAt > r.at))
        return "lastRefillAt malformed or after receipt time";
      if (prevAt !== null && r.at < prevAt) return "receipt time goes backwards";
      if (r.kind === "decision") {
        if (!isCleanString(r.callId)) return "decision receipt without callId";
        if (r.verdict !== "allow" && r.debitMilli !== 0)
          return "non-allow decision carries a debit";
        if (r.verdict === "allow" && r.tier > 3) return "allow at tier 4";
        if (r.verdict === "allow" && r.tier === 3 && r.debitMilli !== 0)
          return "Tier 3 allow carries an auto debit (Tier 3 is human-only)";
        if (r.auto === true && (r.verdict !== "allow" || r.tier > 2 || r.debitMilli <= 0))
          return "auto receipt must be an allow at tier <= 2 with debit > 0";
        if (r.auto === false && r.debitMilli !== 0)
          return "non-auto decision carries a debit";
      } else {
        if (r.callId !== null) return `${r.kind} receipt carries a callId`;
        if (r.debitMilli !== 0) return `${r.kind} receipt carries a debit`;
        if (r.tier !== 4) return `${r.kind} receipt tier is not 4`;
        if (r.auto === true) return `${r.kind} receipt claims auto`;
      }
      if (prevEpoch > 0 && r.epoch > prevEpoch && r.kind !== "envelope_install")
        return `epoch jumped ${prevEpoch} -> ${r.epoch} without an envelope_install receipt`;
      if (opts.budget && r.budgetAvailableMilli > opts.budget.capacityMilli)
        return "budgetAvailableMilli exceeds budget capacity";
      return null;
    })();
    if (consistency) {
      problems.push(`receipt ${base + i}: ${consistency}`);
      break;
    }
    if (r.auto === undefined && !legacyAutoWarned) {
      legacyAutoWarned = true;
      warnings.push("receipts without the pass-2 auto flag present: auto/human debit consistency is only partially checked for those receipts");
    }
    prevAt = r.at;
    prevEpoch = r.epoch;
    totalDebitMilli += r.debitMilli;
    if (opts.budget && segmentAvailable !== null) {
      const refillAt = r.lastRefillAt ?? r.at;
      if (r.kind === "envelope_install") {
        // New segment (capacity may have changed; not in the receipt).
        // Remainder/lastRefillAt carry exactly from the install
        // receipt itself (Round 3), so the NEXT receipt recomputes
        // exactly instead of assuming remainder 0.
        segmentAvailable = r.budgetAvailableMilli;
        segmentLastAt = refillAt;
        segmentRemainder = r.refillRemainderMilli ?? 0;
      } else {
        let expected = segmentAvailable;
        if (segmentLastAt !== null && refillAt > segmentLastAt) {
          const total = (refillAt - segmentLastAt) * opts.budget.refillMilliPerSecond +
            segmentRemainder;
          expected = Math.min(opts.budget.capacityMilli,
            expected + Math.floor(total / 1000));
          segmentRemainder = expected >= opts.budget.capacityMilli ? 0 : total % 1000;
        }
        expected -= r.debitMilli;
        if (expected !== r.budgetAvailableMilli)
          problems.push(`receipt ${base + i}: budgetAvailableMilli ${r.budgetAvailableMilli} ` +
            `does not recompute (expected ${expected} from prior available, refill, debit ${r.debitMilli})`);
        segmentAvailable = r.budgetAvailableMilli;
        segmentLastAt = Math.max(segmentLastAt ?? refillAt, refillAt);
        if (r.refillRemainderMilli !== undefined)
          segmentRemainder = r.refillRemainderMilli;
      }
    }
    prev = receiptHash;
  }
  if (opts.anchorPin) {
    const anchor = verifyAnchorPin(opts.anchorPin, receipts, {
      checkerPublicKeyHex: opts.checkerPublicKeyHex,
      now: opts.now ?? 0, maxAgeMs: opts.maxAgeMs ?? Number.MAX_SAFE_INTEGER,
      maxLagReceipts: opts.maxLagReceipts, checkpoint: opts.checkpoint,
      expectedBudgetStateHash: opts.expectedBudgetStateHash,
      expectedPolicyHash: opts.expectedPolicyHash,
      expectedEnvelopeHash: opts.expectedEnvelopeHash });
    for (const problem of anchor.problems) problems.push(`anchor: ${problem}`);
    for (const warning of anchor.warnings) warnings.push(`anchor: ${warning}`);
    const pinCounter = opts.anchorPin.doc?.ledgerCounter;
    if (opts.expectedLedgerCounter !== undefined && pinCounter !== undefined &&
        opts.expectedLedgerCounter < pinCounter)
      problems.push(`ledger counter ${opts.expectedLedgerCounter} is below the anchor-pinned counter ${pinCounter} (store rollback)`);
  }
  return { ok: problems.length === 0, problems, warnings,
    receiptCount: base + receipts.length,
    headHash: receipts.length ? receipts[receipts.length - 1].receiptHash
      : (opts.checkpoint?.headHash ?? "0".repeat(64)),
    totalDebitMilli,
    finalBudgetAvailableMilli: receipts.length
      ? receipts[receipts.length - 1].budgetAvailableMilli : null };
}

function safeActionHash(p: Proposal): string | null {
  try { return actionHashOf(p); } catch { return null; }
}
function safeSnapshotHash(p: Proposal): string | null {
  try { return executorSnapshotHash(p); } catch { return null; }
}
