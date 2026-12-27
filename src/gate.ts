import { deepFreeze, errorText, hashJson, isCleanString, isHex64, parseAmount, snapshotFreeze, strictKeys } from "./canonical.ts";
import { DOMAINS, cloneKeyPair, keyMaterialProblem, signDoc, signed, signedEnvelopeProblem, verifyDoc, type KeyPair, type Signed } from "./keys.ts";
import { applicability, burnPlanForAllow, callCapFor, deriveTier, preliminaryTier, windowCount, windowSum } from "./decision.ts";
import type { ApprovalReceipt, AuditPayload, ModelCallReceipt, PaymentReceipt, ToolCallReceipt } from "./neuron.ts";
import { receiptLeaf, validateNeuronReceipt } from "./neuron.ts";
import { EFFECTS, matchForbid, type CompiledPolicy, type EffectClass, type RiskTier, type ToolRegistration } from "./policy.ts";
import { capabilityCovers, chainHashOf, verifyCapabilityChain, type CapabilityDoc } from "./capability.ts";
import { checkEvidence, evidenceHashOf, type EvidenceCommitment } from "./evidence.ts";
import { InMemoryAuthorityStore, type AuthorityStore, type PolicyState, type SpendEvent } from "./store.ts";
export { evidenceHashOf };

/** Deterministic checker (synthetic yard). Presenter proof-of-possession
 * by the registered agent / leaf holder, registry-derived effects
 * (highest tier), strict schemas, snapshot+freeze intake, hash-only
 * signed receipts, validate-then-commit atomicity through a pluggable
 * store. evaluate never throws on hostile input/throwables. Construction
 * is a proof obligation: successor inheritance or signed reset must be
 * proven, config must cohere, opts are snapshot-copied. This is a custom
 * signed-policy authority checker; "Proof-Carrying Authority Compiler"
 * is a research name only and compiles to no Cedar/UCAN/Solana target. */
export interface Proposal {
  agentId: string; callId: string; tool: string; action: string;
  effect: EffectClass; args: Record<string, unknown>;
  amount?: string; mint?: string; recipient?: string;
  irreversibleOnPerson?: boolean; modelReceipt?: ModelCallReceipt;
}
const PROPOSAL_KEYS = ["agentId","callId","tool","action","effect","args","amount","mint","recipient",
  "irreversibleOnPerson","modelReceipt"];

export interface ApprovalTokenDoc {
  v: 4; approver: string; agentId: string; callId: string;
  actionHash: string; policyHash: string; action: string; tool: string;
  effect: EffectClass; effectiveEffects: EffectClass[];
  recipient: string | null; amount: string | null; mint: string | null;
  capabilityChainHash: string | null; evidenceHash: string;
  modelOutputHash: string | null;
  /** WYSIWYS: canonical human-readable rendering of exactly what the
   * approver is approving (recipient/amount/effect/expiry/args), and its
   * hash. The approver signature covers both, so the signature binds what
   * the human was shown, not only opaque hashes. The gate recomputes the
   * rendering from the proposal and refuses any mismatch. Limit, plain:
   * this proves the signed rendering matches the payload; it cannot prove
   * a human read it, was uncoerced, or held the key personally. Single
   * named approver only; quorum is future work, not implemented. */
  rendering: string; renderingHash: string;
  nonce: string; issuedAt: number; expiresAt: number; tier: 2 | 3;
}
const TOKEN_KEYS = ["v","approver","agentId","callId","actionHash","policyHash","action","tool","effect",
  "effectiveEffects","recipient","amount","mint","capabilityChainHash","evidenceHash","modelOutputHash",
  "rendering","renderingHash","nonce","issuedAt","expiresAt","tier"];
/** Bounded display of one string: long values are truncated with their
 * full length + hash, so the rendering itself stays bounded (RA pass2
 * WYSIWYS: a 60k-char arg produced a 60k-char rendering). */
function boundedDisplay(value: string, max = 160): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max)}...[truncated: ${value.length} chars, sha256 ${hashJson({ value })}]`;
}
const codepointsOf = (s: string): string =>
  [...s].slice(0, 32).map((c) => `U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`).join(" ") +
  ([...s].length > 32 ? ` ... (${[...s].length} codepoints total)` : "");
/** Confusable/homoglyph risk: any non-ASCII in the recipient (Cyrillic/
 * Greek lookalikes, mixed scripts) is flagged with codepoints so the
 * approver can distinguish a homoglyph payee from the real one. */
export function recipientConfusableWarning(recipient: string): string | null {
  const nonAscii = [...recipient].filter((c) => c.codePointAt(0)! > 0x7e);
  if (nonAscii.length === 0) return null;
  return `WARNING: recipient contains non-ASCII/confusable characters (${nonAscii.slice(0, 16).join("")}); ` +
    `verify codepoints exactly: ${codepointsOf(recipient)}`;
}
function humanAmount(amount: string, decimals: number): string {
  const neg = amount.startsWith("-"); const digits = (neg ? amount.slice(1) : amount).padStart(decimals + 1, "0");
  const whole = decimals === 0 ? digits : digits.slice(0, -decimals);
  const frac = decimals === 0 ? "" : `.${digits.slice(-decimals)}`;
  return `${neg ? "-" : ""}${whole}${frac}`;
}
/** Canonical plain summary an approver UI must show verbatim before the
 * approver signs. Deterministic, bounded length. Includes approver,
 * policy hash, evidence, capability, human units + signed mint label,
 * absent-vs-literal-"none" distinction, confusable warning + recipient
 * codepoints, and a hash of the full args (RA pass2 WYSIWYS). The gate
 * recomputes it from the exact proposal/presentation and refuses any
 * mismatch. Signature binds this rendering; it does not prove a human
 * read, understood, or was uncoerced. */
export function approvalRenderingFor(input: {
  proposal: Proposal; effectiveEffects: EffectClass[]; tier: 2 | 3; expiresAt: number;
  approver?: string; policy?: CompiledPolicy; policyHash?: string;
  evidence?: EvidenceCommitment[];
  capabilityChainHash?: string | null; capabilityTierCeiling?: number;
}): string {
  const p = input.proposal;
  const argKeys = Object.keys(p.args ?? {}).sort();
  const argLines = argKeys.slice(0, 32).map((k) =>
    `Arg ${boundedDisplay(k, 64)}: ${boundedDisplay(JSON.stringify((p.args as Record<string, unknown>)[k]) ?? "undefined")}`);
  if (argKeys.length > 32) argLines.push(`Args truncated: showing 32 of ${argKeys.length} args`);
  let argsHash = GENESIS_RENDER;
  try { argsHash = hashJson(p.args ?? {}); } catch { /* genesis */ }
  const mintReg = p.mint !== undefined
    ? input.policy?.doc.mints?.find((m) => m.mint === p.mint) : undefined;
  const recipientLine = p.recipient === undefined
    ? "Recipient: (absent — no recipient in this proposal)"
    : p.recipient === "none"
      ? 'Recipient: "none" (literal string, not absent)'
      : `Recipient: ${boundedDisplay(p.recipient)}`;
  const amountLine = p.amount === undefined
    ? "Amount: (absent — no amount in this proposal)"
    : mintReg
      ? `Amount: ${p.amount} base units = ${humanAmount(p.amount, mintReg.decimals)} ${mintReg.label}`
      : `Amount: ${p.amount} base units (human value UNKNOWN: mint has no signed label/decimals in policy — do not sign on amount alone)`;
  const mintLine = p.mint === undefined
    ? "Mint: (absent — no mint in this proposal)"
    : mintReg
      ? `Mint: ${boundedDisplay(p.mint)} (signed label: ${mintReg.label}, ${mintReg.decimals} decimals)`
      : `Mint: ${boundedDisplay(p.mint)} (no signed label/decimals in policy)`;
  const evidence = input.evidence ?? [];
  const lines = [
    `Approve Tier ${input.tier} action`,
    `Approver: ${input.approver !== undefined ? boundedDisplay(input.approver) : "(unspecified — do not sign a rendering that does not name you)"}`,
    `Policy hash: ${boundedDisplay(input.policyHash ?? input.policy?.policyHash ?? "(unspecified — do not sign)")}`,
    // Payload hash near the top, before every truncatable line, so the
    // 6000-char hard cap can never cut it off (RA pass3 N2: truncation
    // previously removed the final Payload hash line entirely).
    `Payload hash: ${actionHashOf(p)}`,
    `Tool: ${boundedDisplay(p.tool)}`,
    `Action: ${boundedDisplay(p.action)}`,
    `Effect: ${p.effect}`,
    `Effective effects: ${input.effectiveEffects.join("+")}`,
    recipientLine,
    ...(p.recipient !== undefined
      ? [`Recipient codepoints: ${codepointsOf(p.recipient)}`] : []),
    ...(p.recipient !== undefined && recipientConfusableWarning(p.recipient)
      ? [recipientConfusableWarning(p.recipient)!] : []),
    amountLine,
    mintLine,
    `Irreversible on person: ${p.irreversibleOnPerson === true ? "yes" : "no"}`,
    `Agent: ${boundedDisplay(p.agentId)}`,
    `Call: ${boundedDisplay(p.callId)}`,
    evidence.length
      ? `Evidence: ${evidence.map((e) => `${e.kind}:${e.hash}`).join(", ")}`
      : "Evidence: none presented",
    `Capability chain hash: ${input.capabilityChainHash ?? "(none presented)"}` +
      (input.capabilityTierCeiling !== undefined
        ? ` (leaf tier ceiling ${input.capabilityTierCeiling})` : ""),
    `Args hash (full args): ${argsHash}`,
    `Expires: ${Number.isSafeInteger(input.expiresAt) && input.expiresAt >= 0 ? new Date(input.expiresAt).toISOString() : "(malformed expiry — do not sign)"}`,
    // Arg lines last: they are the only truncatable part. Every
    // critical line (payload hash, args hash, expiry) precedes them.
    ...argLines,
  ];
  const text = lines.join("\n");
  if (text.length <= MAX_RENDERING_CHARS) return text;
  // Hard cap INCLUDING the truncation suffix (RA pass3 N2: slicing to
  // 5900 then appending a ~122-char suffix produced 6022 chars).
  const suffix = `\n[rendering truncated to ${MAX_RENDERING_CHARS} chars; full rendering hash ${hashJson({ rendering: text })}]`;
  return text.slice(0, MAX_RENDERING_CHARS - suffix.length) + suffix;
}
/** WYSIWYS rendering hard cap, suffix included. Payload hash line is
 * always present (it precedes all truncatable arg lines). */
export const MAX_RENDERING_CHARS = 6000;
const GENESIS_RENDER = "0".repeat(64);

export interface ActionCertificate {
  v: 2; agentId: string; callId: string; actionHash: string; policyHash: string;
  capabilityChainHash: string | null; evidenceHash: string; allowanceHash: string;
  tier: 2 | 3; nonce: string; expiresAt: number;
}
const CERT_KEYS = ["v","agentId","callId","actionHash","policyHash","capabilityChainHash","evidenceHash",
  "allowanceHash","tier","nonce","expiresAt"];

export interface PresenterProofDoc {
  v: 1; holder: string; holderPublicKeyHex: string; agentId: string; callId: string;
  actionHash: string; capabilityChainHash: string | null; policyHash: string | null;
  nonce: string; issuedAt: number; expiresAt: number;
}
const PRESENTER_KEYS = ["v","holder","holderPublicKeyHex","agentId","callId","actionHash",
  "capabilityChainHash","policyHash","nonce","issuedAt","expiresAt"];

export interface AdminDoc {
  v: 1;
  action: "pause" | "unpause" | "revoke_capability" | "revoke_approver" | "clock_recovery" | "prune_receipts" | "clock_checkpoint";
  /** revoke_*: id/name. clock_recovery: new high-water ms as decimal
   * string (issuer only). clock_checkpoint: recovery-floor ms as decimal
   * string (issuer + approver co-signature, see below; attests the clock
   * was sane through that explicit time, advancing the floor that bounds
   * pruning retention and recovery).
   * prune_receipts: head hash to prune through
   * (issuer only; host must archive checkpoint pin + state first). */
  target: string | null; policyHash: string; nonce: string; issuedAt: number; expiresAt: number;
  /** Required exact warning acknowledgement on clock_checkpoint, and on
   * clock_recovery when the target advances the floor beyond
   * floor + maxFutureSkewMs. Refused on every other action. */
  warningAck?: string;
}
export function signAdmin(key: KeyPair, doc: AdminDoc): Signed<AdminDoc> {
  return signed(key, DOMAINS.admin, snapshotFreeze(doc));
}
/** Exact acknowledgement both floor-advance signers must sign (RA
 * pass3 N1). A checkpoint signed from a poisoned host clock permanently
 * floors logical time, prunes spend, refills period caps, and blocks
 * recovery below the floor; the ack forces that consequence and the
 * independent-time-source duty into the signed bytes. */
export const CLOCK_FLOOR_WARNING_ACK =
  "WARNING ACK: this advances the recovery floor to the explicit target time in this document. " +
  "Flooring logical time is permanent in this store: it can prune spend/nonce records, refill " +
  "period caps, and block clock recovery below the floor. The target was verified against an " +
  "independent time source, not the host clock alone, and this was not automated from the host clock.";
/** Approver co-signature for a floor advance. clock_checkpoint ALWAYS
 * requires it (issuer-only / automated host-clock checkpointing is
 * refused); clock_recovery requires it when the target advances the
 * floor beyond floor + maxFutureSkewMs, so recovery cannot be used as
 * a checkpoint substitute at a poisoned time. Binds the explicit floor
 * target, the issuer admin nonce, and the warning ack. */
export interface ClockFloorCoSignDoc {
  v: 1; action: "clock_checkpoint_cosign" | "clock_recovery_cosign";
  approver: string; policyHash: string; target: string; adminNonce: string;
  warningAck: string; issuedAt: number; expiresAt: number;
}
export function signClockFloorCoSignature(key: KeyPair, doc: ClockFloorCoSignDoc): Signed<ClockFloorCoSignDoc> {
  return signed(key, DOMAINS.admin, snapshotFreeze(doc));
}

export type Verdict = "allow" | "refuse" | "escalate" | "halt_unknown";
export interface GateResult {
  verdict: Verdict; tier: RiskTier; reason: string; reasonCode: string;
  payloadHash: string; receipt: ApprovalReceipt;
  /** Frozen canonical snapshot. The executor must execute this, never the
   * caller's original object. Null only when intake itself was malformed. */
  proposalSnapshot: Proposal | null;
  /** Plaintext audit payload (incl. commitment salt). ABSENT by default;
   * present only when the gate was constructed with
   * includeAuditPayload: true (explicit opt-in, RA pass2 privacy).
   * Never embedded in the receipt/log and never persisted by the
   * gate/store. Treat as sensitive; do not log or share. */
  auditPayload?: AuditPayload;
  certificate?: ActionCertificate;
  escalation?: { approvers: string[]; payloadHash: string; policyHash: string;
    tier: RiskTier; reason: string; reasonCode: string; proposal: Proposal | null };
}
export interface Presented {
  capabilityChain?: Signed<CapabilityDoc>[];
  approvalToken?: Signed<ApprovalTokenDoc>;
  evidence?: EvidenceCommitment[];
  certificate?: ActionCertificate;
  presenterProof?: Signed<PresenterProofDoc>;
}
const PRESENTED_KEYS = ["capabilityChain","approvalToken","evidence","certificate","presenterProof"];

export function actionHashOf(p: Proposal): string {
  return hashJson({
    agentId: p.agentId, callId: p.callId, tool: p.tool, action: p.action,
    effect: p.effect, args: p.args, amount: p.amount ?? null, mint: p.mint ?? null,
    recipient: p.recipient ?? null, irreversibleOnPerson: p.irreversibleOnPerson ?? null,
    modelReceiptHash: p.modelReceipt ? hashJson(p.modelReceipt) : null,
  });
}
export const payloadHashOf = actionHashOf;

export function effectiveEffectsFor(policy: CompiledPolicy, tool: string): EffectClass[] | null {
  const reg = policy.toolsByName.get(tool);
  return reg ? [...reg.effects] : null;
}
export function buildCertificate(input: {
  proposal: Proposal; policy: CompiledPolicy;
  capabilityChain?: Signed<CapabilityDoc>[]; evidence?: EvidenceCommitment[];
  allowanceHash: string; tier: 2 | 3; nonce: string; expiresAt: number;
}): ActionCertificate {
  if (![2,3].includes(input.tier) || !Number.isSafeInteger(input.expiresAt) || input.expiresAt < 0)
    throw new Error("buildCertificate: tier/expiresAt malformed");
  return { v: 2, agentId: input.proposal.agentId, callId: input.proposal.callId,
    actionHash: actionHashOf(input.proposal), policyHash: input.policy.policyHash,
    capabilityChainHash: input.capabilityChain ? chainHashOf(input.capabilityChain) : null,
    evidenceHash: evidenceHashOf(input.evidence), allowanceHash: input.allowanceHash,
    tier: input.tier, nonce: input.nonce, expiresAt: input.expiresAt };
}
/** Presenter proof is bound to the policy hash (Round 3): a proof minted
 * under one policy cannot allow under another sharing the agent key.
 * Pass `policy` or `policyHash`; omitting both mints an unbound proof the
 * gate refuses. */
export function presenterProofFor(key: KeyPair, input: {
  proposal: Proposal; capabilityChain?: Signed<CapabilityDoc>[] | null;
  policy?: CompiledPolicy; policyHash?: string;
  nonce: string; issuedAt: number; expiresAt: number;
}): Signed<PresenterProofDoc> {
  return { ...signed(key, DOMAINS.presenter, {
    v: 1, holder: input.proposal.agentId, holderPublicKeyHex: key.publicKeyHex,
    agentId: input.proposal.agentId, callId: input.proposal.callId,
    actionHash: actionHashOf(input.proposal),
    capabilityChainHash: input.capabilityChain ? chainHashOf(input.capabilityChain) : null,
    policyHash: input.policyHash ?? input.policy?.policyHash ?? null,
    nonce: input.nonce, issuedAt: input.issuedAt, expiresAt: input.expiresAt,
  } satisfies PresenterProofDoc), signer: input.proposal.agentId };
}
export function approvalTokenFor(approverKey: KeyPair, input: {
  approver: string; proposal: Proposal; policy: CompiledPolicy;
  capabilityChain?: Signed<CapabilityDoc>[] | null; evidence?: EvidenceCommitment[];
  tier: 2 | 3; nonce: string; issuedAt: number; expiresAt: number;
  extra?: Partial<ApprovalTokenDoc>;
}): Signed<ApprovalTokenDoc> {
  const p = input.proposal;
  const effectiveEffects = effectiveEffectsFor(input.policy, p.tool) ?? [p.effect];
  const rendering = approvalRenderingFor({ proposal: p, effectiveEffects,
    tier: input.tier, expiresAt: input.expiresAt, approver: input.approver,
    policy: input.policy, evidence: input.evidence ?? [],
    capabilityChainHash: input.capabilityChain ? chainHashOf(input.capabilityChain) : null,
    capabilityTierCeiling: input.capabilityChain?.length
      ? input.capabilityChain[input.capabilityChain.length - 1].doc.tierCeiling : undefined });
  const doc: ApprovalTokenDoc = {
    v: 4, approver: input.approver, agentId: p.agentId, callId: p.callId,
    actionHash: actionHashOf(p), policyHash: input.policy.policyHash,
    action: p.action, tool: p.tool, effect: p.effect,
    effectiveEffects,
    recipient: p.recipient ?? null, amount: p.amount ?? null, mint: p.mint ?? null,
    capabilityChainHash: input.capabilityChain ? chainHashOf(input.capabilityChain) : null,
    evidenceHash: evidenceHashOf(input.evidence),
    modelOutputHash: p.modelReceipt?.outputHash ?? null,
    rendering, renderingHash: hashJson({ rendering }),
    nonce: input.nonce, issuedAt: input.issuedAt, expiresAt: input.expiresAt, tier: input.tier,
    ...input.extra,
  };
  return { ...signed(approverKey, DOMAINS.approval, doc), signer: input.approver };
}

const GENESIS = "0".repeat(64);
class RefusalRateLimitError extends Error {}
/** Salted commitments (RA pass2 privacy): every amount/recipient/mint/
 * spend/burn commitment is salted with a per-policy secret held by the
 * checker (derived from the checker private key + policy hash) and
 * disclosed only inside an opted-in audit payload/bundle. A receipt
 * alone therefore does not dictionary-reveal amount/recipient/spend
 * (unsalted hashes fell to candidate scans in milliseconds). A salt
 * holder can dictionary-check again — that is the disclosure tradeoff,
 * stated plainly. */
export const commitmentSaltFor = (checkerPrivateKeyHex: string, policyHash: string): string =>
  hashJson({ commitmentSalt: checkerPrivateKeyHex, policyHash });
export const saltedCommitmentOf = (label: string, value: unknown, salt: string): string =>
  hashJson({ commitment: label, salt, value });
export const burnHashOf = (kind: "approval" | "cert" | "presenter" | "call" | "admin",
  key: string, salt: string): string => saltedCommitmentOf(`burn:${kind}`, key, salt);
export const spendCommitmentOf = (e: SpendEvent, salt: string): string =>
  saltedCommitmentOf("spend", e, salt);
export const presentationHashOf = (presented: Presented): string => hashJson({
  capabilityChain: presented.capabilityChain ?? null,
  approvalToken: presented.approvalToken ?? null,
  certificate: presented.certificate ?? null,
  evidence: presented.evidence ?? null,
  presenterProof: presented.presenterProof ?? null,
});
export function stateHashOf(state: { nonces: string[]; certNonces: string[]; calls: string[];
  presenterNonces: string[]; spendEvents: SpendEvent[]; highWaterMs?: number }, salt: string): string {
  return hashJson({
    approvalNonceHashes: state.nonces.map((k) => burnHashOf("approval", k, salt)).sort(),
    certNonceHashes: state.certNonces.map((k) => burnHashOf("cert", k, salt)).sort(),
    callHashes: state.calls.map((k) => burnHashOf("call", k, salt)).sort(),
    presenterNonceHashes: state.presenterNonces.map((k) => burnHashOf("presenter", k, salt)).sort(),
    spendCommitments: state.spendEvents.map((e) => spendCommitmentOf(e, salt)),
    highWaterMs: state.highWaterMs ?? 0 });
}
/** Same stateHash from commitment sets (hash-only log verifier side). */
export function stateHashOfCommitments(c: { approvalNonceHashes: string[]; certNonceHashes: string[];
  callHashes: string[]; presenterNonceHashes: string[]; spendCommitments: string[];
  highWaterMs?: number }): string {
  return hashJson({
    approvalNonceHashes: [...c.approvalNonceHashes].sort(),
    certNonceHashes: [...c.certNonceHashes].sort(),
    callHashes: [...c.callHashes].sort(),
    presenterNonceHashes: [...c.presenterNonceHashes].sort(),
    spendCommitments: c.spendCommitments,
    highWaterMs: c.highWaterMs ?? 0 });
}
export interface GateOptions {
  store?: AuthorityStore;
  now?: () => number;
  checkerKey?: KeyPair;
  /** Session-key mode: host holds the agent session key and the gate mints
   * the presenter proof internally. Leaf holder must still equal session
   * agent, so truncation/bearer presentation through this gate refuses. */
  sessionAgentId?: string;
  sessionKey?: KeyPair;
  /** When true, this gate only evaluates proposals for the session agent;
   * other agents (even with valid own proofs) refuse. Requires a session:
   * sessionExclusive without sessionAgentId/sessionKey is a construction
   * error, never a silent no-op (L5). Default false. */
  sessionExclusive?: boolean;
  /** Successor policy: inherit runtime pause/revocation/spend/nonce state
   * from this predecessor policy hash partition in the same store, unless
   * a signed successorResetAck (issuer) explicitly resets it. Construction
   * PROVES one of: inheritance happened now, target was already inherited
   * from that predecessor, or a valid signed reset was applied/recorded.
   * Missing/wrong/late predecessor is a construction failure, never
   * silent fresh state (L2 HIGH). A policy declaring supersedesHash must
   * be opened with predecessorPolicyHash === supersedesHash. */
  predecessorPolicyHash?: string;
  successorResetAck?: Signed<SuccessorResetDoc>;
  /** Issuer-signed fresh-start acknowledgement naming THIS policy.
   * Required to open a policy with no predecessor named while another
   * policy partition with real (genesis) state exists in the store —
   * a fresh-compile rotation that omits supersedesHash/predecessor
   * therefore fails construction instead of silently starting fresh
   * (RA pass2 M2). Not needed for the first policy in an empty store
   * or reconstruction of an already-proven partition. */
  freshStartAck?: Signed<FreshStartDoc>;
  /** Explicit opt-in: include plaintext auditPayload (+ commitment
   * salt) in GateResult. Default false: auditPayload is absent. */
  includeAuditPayload?: boolean;
  /** TEST_ONLY replay only: commitment salt disclosed in the audit
   * bundle, so the unsigned replay reproduces salted commitments.
   * A signed gate derives its salt from the checker key and refuses
   * this option. */
  commitmentSalt?: string;
  /** Bound on non-allow (refuse/escalate/halt) receipts committed per
   * rolling logical hour; beyond it evaluate halts with an uncommitted
   * unsigned-halt receipt (receipt-spam bound). Default 1000. */
  maxNonAllowReceiptsPerHour?: number;
  /** Future-clock poisoning bound: a raw clock reading more than this far
   * ahead of the established high-water mark halts (clock_future_skew)
   * and does NOT advance the high-water mark. Default 3600000 (1h).
   * Recovery is an issuer-signed clock_recovery admin doc. Tradeoff: a
   * gate idle longer than the bound needs that admin doc (or a larger
   * configured bound) before it will decide again. */
  maxFutureSkewMs?: number;
}
const GATE_OPTION_KEYS = ["store","now","checkerKey","sessionAgentId","sessionKey",
  "sessionExclusive","predecessorPolicyHash","successorResetAck","maxFutureSkewMs",
  "freshStartAck","includeAuditPayload","commitmentSalt","maxNonAllowReceiptsPerHour"];
export const DEFAULT_MAX_NON_ALLOW_RECEIPTS_PER_HOUR = 1000;
export const DEFAULT_MAX_FUTURE_SKEW_MS = 3600_000;
export interface SuccessorResetDoc {
  v: 1; issuer: string; predecessorPolicyHash: string; successorPolicyHash: string;
  issuedAt: number;
}
export function signSuccessorReset(key: KeyPair, doc: SuccessorResetDoc): Signed<SuccessorResetDoc> {
  return signed(key, DOMAINS.successorReset, snapshotFreeze(doc));
}
export interface FreshStartDoc {
  v: 1; issuer: string; policyHash: string; issuedAt: number;
}
export function signFreshStartAck(key: KeyPair, doc: FreshStartDoc): Signed<FreshStartDoc> {
  return signed(key, DOMAINS.freshStart, snapshotFreeze(doc));
}
const UNSIGNED_REPLAY_TOKEN = Symbol("unsigned-replay-test-only");

export class ApprovalGate {
  #policy: CompiledPolicy;
  #store: AuthorityStore;
  #nowFn: () => number;
  #checkerKey: KeyPair | null;
  #sessionAgentId: string | undefined;
  #sessionKey: KeyPair | null;
  #sessionExclusive: boolean;
  #maxFutureSkewMs: number;
  #unsignedTest: boolean;
  #includeAuditPayload: boolean;
  #salt: string;
  #maxNonAllowReceiptsPerHour: number;
  /** K7: malformed/wrong checker (or session) key material does not throw
   * out of evaluate and never allows: evaluate halts with this reason. */
  #checkerKeyProblem: string | null = null;
  #sessionKeyProblem: string | null = null;
  constructor(policy: CompiledPolicy, optsIn: GateOptions = {}, internalToken?: symbol) {
    this.#policy = policy;
    this.#unsignedTest = internalToken === UNSIGNED_REPLAY_TOKEN;
    // Snapshot opts by descriptor: accessor/hostile opts and unknown keys
    // (incl. the removed allowUnsignedReplay flag) are construction
    // errors. Key material is cloned; mutating opts or the caller's key
    // objects after construction has no effect (RA pass1 opts probe).
    if (!optsIn || typeof optsIn !== "object" || Array.isArray(optsIn))
      throw new Error("ApprovalGate opts must be an object");
    const opts: Record<string, unknown> = {};
    for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(optsIn))) {
      if (d.get || d.set) throw new Error(`ApprovalGate opts.${k} is an accessor; plain values only`);
      if (!GATE_OPTION_KEYS.includes(k))
        throw new Error(`ApprovalGate unknown option "${k}" (strict config; allowUnsignedReplay was removed: use ApprovalGate.forUnsignedReplay_TEST_ONLY)`);
      if (d.value !== undefined) opts[k] = d.value;
    }
    const o = opts as GateOptions;
    // Store wrap (RA pass2 residual): capture bound store methods at
    // construction; swapping store.transact/snapshot/inheritState/
    // listPartitions/claimSuccessor afterwards has no effect on this gate.
    const rawStore = o.store ?? new InMemoryAuthorityStore();
    if (!rawStore || typeof rawStore.transact !== "function" ||
        typeof rawStore.snapshot !== "function" ||
        typeof rawStore.inheritState !== "function" ||
        typeof rawStore.listPartitions !== "function" ||
        typeof rawStore.claimSuccessor !== "function")
      throw new Error("ApprovalGate store must implement transact/snapshot/inheritState/listPartitions/claimSuccessor (successor fencing contract)");
    const captured = {
      transact: rawStore.transact.bind(rawStore),
      snapshot: rawStore.snapshot.bind(rawStore),
      inheritState: rawStore.inheritState.bind(rawStore),
      listPartitions: rawStore.listPartitions.bind(rawStore),
      claimSuccessor: rawStore.claimSuccessor.bind(rawStore),
      label: typeof rawStore.label === "string" ? rawStore.label : "custom store",
      shared: rawStore.shared === true,
    };
    this.#store = Object.freeze(captured) as AuthorityStore;
    if (o.now !== undefined && typeof o.now !== "function")
      throw new Error("ApprovalGate now must be a function");
    this.#nowFn = o.now ?? Date.now;
    if (o.maxFutureSkewMs !== undefined &&
        (!Number.isSafeInteger(o.maxFutureSkewMs) || o.maxFutureSkewMs < 0))
      throw new Error("maxFutureSkewMs must be a non-negative safe integer");
    this.#maxFutureSkewMs = o.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
    if (o.includeAuditPayload !== undefined && typeof o.includeAuditPayload !== "boolean")
      throw new Error("includeAuditPayload must be boolean");
    this.#includeAuditPayload = o.includeAuditPayload === true;
    if (o.maxNonAllowReceiptsPerHour !== undefined &&
        (!Number.isSafeInteger(o.maxNonAllowReceiptsPerHour) || o.maxNonAllowReceiptsPerHour <= 0))
      throw new Error("maxNonAllowReceiptsPerHour must be a positive safe integer");
    this.#maxNonAllowReceiptsPerHour =
      o.maxNonAllowReceiptsPerHour ?? DEFAULT_MAX_NON_ALLOW_RECEIPTS_PER_HOUR;
    if (o.commitmentSalt !== undefined && !this.#unsignedTest)
      throw new Error("commitmentSalt is TEST_ONLY replay input; a signed gate derives its salt from the checker key");
    if (o.commitmentSalt !== undefined && !isHex64(o.commitmentSalt))
      throw new Error("commitmentSalt must be hex64");
    if (!o.checkerKey && !this.#unsignedTest)
      throw new Error("ApprovalGate requires a checker signing key (unsigned replay exists only via ApprovalGate.forUnsignedReplay_TEST_ONLY)");
    this.#checkerKey = null;
    if (o.checkerKey) {
      try { this.#checkerKey = cloneKeyPair(o.checkerKey); }
      catch (e) { this.#checkerKeyProblem = `checker key malformed: ${errorText(e)}`; }
      if (this.#checkerKey)
        this.#checkerKeyProblem = keyMaterialProblem(this.#checkerKey, policy.doc.checkerPublicKeyHex);
    }
    this.#salt = o.commitmentSalt ??
      (this.#checkerKey && !this.#checkerKeyProblem
        ? commitmentSaltFor(this.#checkerKey.privateKeyHex, policy.policyHash)
        : hashJson({ unsignedTestSalt: policy.policyHash }));
    if ((o.sessionAgentId === undefined) !== (o.sessionKey === undefined))
      throw new Error("sessionAgentId and sessionKey must appear together");
    if (o.sessionExclusive === true && o.sessionAgentId === undefined)
      throw new Error("sessionExclusive requires sessionAgentId/sessionKey (contradictory config refused, L5)");
    if (o.sessionExclusive !== undefined && typeof o.sessionExclusive !== "boolean")
      throw new Error("sessionExclusive must be boolean");
    this.#sessionExclusive = o.sessionExclusive === true;
    this.#sessionAgentId = o.sessionAgentId;
    this.#sessionKey = null;
    if (o.sessionAgentId) {
      const agent = policy.agentsById.get(o.sessionAgentId);
      if (!agent) throw new Error("sessionAgentId is not a registered agent");
      try { this.#sessionKey = cloneKeyPair(o.sessionKey!); }
      catch (e) { this.#sessionKeyProblem = `session key malformed: ${errorText(e)}`; }
      if (this.#sessionKey)
        this.#sessionKeyProblem = keyMaterialProblem(this.#sessionKey, agent.publicKeyHex);
    }
    // Successor / fresh-start proof obligation (L2 + RA pass2 M2). The
    // unsigned TEST_ONLY replay gate is the sole exception: it reproduces
    // a bundle decision against seeded prior state and its receipts are
    // marked unsigned-test and rejected by verifiers by default, so it
    // cannot launder authority. Construction NEVER initializes this
    // policy partition: the signed genesis marker is created by the
    // first committed decision/admin success, so mere construction
    // (health check, demo, config test) manufactures no proof.
    if (!this.#unsignedTest) this.#proveOpening(o);
  }
  #genesisProblem(state: PolicyState, expectedPolicyHash: string): string | null {
    const g = state.genesis;
    if (!g) return "predecessor partition has no signed genesis marker (mere construction or seeded empty partition is not predecessor-state proof; a real predecessor decision/admin must have committed first)";
    if (g.policyHash !== expectedPolicyHash)
      return "predecessor genesis marker names a different policy hash";
    if (!verifyDoc(g.checkerPublicKeyHex, DOMAINS.genesis,
        { policyHash: g.policyHash, checkerPublicKeyHex: g.checkerPublicKeyHex, at: g.at },
        g.signatureHex))
      return "predecessor genesis marker signature does not verify";
    return null;
  }
  #proveOpening(o: GateOptions): void {
    const policy = this.#policy;
    const supersedes = policy.doc.supersedesHash;
    if (supersedes !== undefined && o.predecessorPolicyHash === undefined)
      throw new Error("successor policy declares supersedesHash: predecessorPolicyHash is required so inheritance or signed reset is proven (policy rotation cannot silently drop pause/revocation/spend/nonces)");
    if (o.predecessorPolicyHash !== undefined) {
      const predHash = o.predecessorPolicyHash;
      if (!isHex64(predHash) || predHash === policy.policyHash)
        throw new Error("predecessorPolicyHash must be a different policy hash (hex64)");
      if (supersedes !== undefined && predHash !== supersedes)
        throw new Error("predecessorPolicyHash does not match the successor policy supersedesHash (wrong predecessor partition refused)");
      if (o.freshStartAck !== undefined)
        throw new Error("freshStartAck and predecessorPolicyHash are mutually exclusive opening proofs");
      let target: PolicyState; let pred: PolicyState;
      try {
        target = this.#store.snapshot(policy.policyHash);
        pred = this.#store.snapshot(predHash);
      } catch (e) { throw new Error(`successor opening could not be proven: ${errorText(e)}`); }
      if (o.successorResetAck !== undefined) {
        const problem = this.#successorResetProblem(o.successorResetAck, predHash);
        if (problem) throw new Error(`successor reset ack refused: ${problem}`);
        const marker = `reset:${predHash}`;
        if (target.initialized && target.inheritedFrom !== marker)
          throw new Error("successor signed reset could not be proven: successor partition already initialized without this signed reset (late reset refused; state would silently diverge)");
        // Single successor claim: reset also claims+seals predecessor.
        let claimed: boolean;
        try { claimed = this.#store.claimSuccessor(predHash, policy.policyHash); }
        catch (e) { throw new Error(`successor signed reset could not be proven: ${errorText(e)}`); }
        if (!claimed)
          throw new Error("successor signed reset refused: predecessor already claimed by a different successor (fork successors refused)");
        try {
          this.#store.transact(policy.policyHash, (st) => {
            if (st.initialized && st.inheritedFrom !== marker)
              throw new Error("successor partition already initialized without this signed reset (late reset refused)");
            st.inheritedFrom = marker;
          });
        } catch (e) { throw new Error(`successor signed reset could not be proven: ${errorText(e)}`); }
        return;
      }
      // Inheritance path.
      if (target.initialized) {
        if (target.inheritedFrom !== predHash)
          throw new Error("successor inheritance not proven: successor partition already initialized without inheriting from this predecessor (late/wrong inheritance refused); construction refused, no silent fresh state");
        // Already inherited: ensure the single claim/seal is recorded.
        let claimed: boolean;
        try { claimed = this.#store.claimSuccessor(predHash, policy.policyHash); }
        catch (e) { throw new Error(`successor inheritance could not be proven: ${errorText(e)}`); }
        if (!claimed)
          throw new Error("successor inheritance refused: predecessor already claimed by a different successor (fork successors refused)");
        return;
      }
      if (!pred.initialized)
        throw new Error("successor inheritance not proven: predecessor partition missing or uninitialized in this store (wrong store or typo'd hash; use a signed reset ack for a genuinely fresh start); construction refused, no silent fresh state");
      const genesisProblem = this.#genesisProblem(pred, predHash);
      if (genesisProblem)
        throw new Error(`successor inheritance not proven: ${genesisProblem}; construction refused, no silent fresh state`);
      if (pred.pendingClockRecovery || pred.pendingPrunedBurnHashes.length > 0 ||
          pred.pendingPrunedSpendCommitments.length > 0)
        throw new Error("successor inheritance refused: predecessor has pending unsignalled clock-recovery/pruning state (M3); flush it with one predecessor decision receipt first, then rotate — inheriting pending signals would break successor log verification");
      if (pred.successorClaim !== undefined && pred.successorClaim !== policy.policyHash)
        throw new Error("successor inheritance refused: predecessor already claimed by a different successor (fork successors refused)");
      let inherited: unknown;
      try { inherited = this.#store.inheritState(predHash, policy.policyHash); }
      catch (e) { throw new Error(`successor inheritance failed: ${errorText(e)}`); }
      if (inherited !== true)
        throw new Error("successor inheritance not proven: inheritance did not happen; construction refused, no silent fresh state");
      return;
    }
    if (o.successorResetAck !== undefined)
      throw new Error("successorResetAck requires predecessorPolicyHash");
    // No predecessor named. If another policy partition with real
    // (genesis) state exists in this store and this partition is not
    // already proven, opening fresh would silently drop that state
    // (fresh-compile rotation omitting supersedesHash, M2a): require a
    // signed fresh-start ack naming this policy.
    let partitions;
    try { partitions = this.#store.listPartitions(); }
    catch (e) { throw new Error(`gate opening could not be proven (store partition listing failed): ${errorText(e)}`); }
    const own = partitions.find((x) => x.policyHash === policy.policyHash);
    const ownProven = !!own && own.initialized &&
      (own.hasGenesis || own.inheritedFrom !== undefined);
    const othersWithState = partitions.filter((x) =>
      x.policyHash !== policy.policyHash && x.hasGenesis);
    if (o.freshStartAck !== undefined) {
      const problem = this.#freshStartProblem(o.freshStartAck);
      if (problem) throw new Error(`fresh-start ack refused: ${problem}`);
      if (!ownProven) {
        const ackHash = hashJson(o.freshStartAck);
        try {
          this.#store.transact(policy.policyHash, (st) => {
            if (st.initialized && !st.genesis && st.inheritedFrom === undefined &&
                st.freshStartAckHash !== undefined && st.freshStartAckHash !== ackHash)
              throw new Error("partition already opened under a different fresh-start ack");
            if (!st.genesis && st.inheritedFrom === undefined) {
              st.inheritedFrom = "fresh-start";
              st.freshStartAckHash = ackHash;
            }
          });
        } catch (e) { throw new Error(`fresh-start opening could not be proven: ${errorText(e)}`); }
      }
      return;
    }
    if (othersWithState.length > 0 && !ownProven)
      throw new Error(
        `gate opening refused: store already holds real state for ${othersWithState.length} other ` +
        `policy partition(s) (${othersWithState.map((x) => x.policyHash.slice(0, 12)).join(", ")}...); ` +
        "opening this policy with no predecessor named would silently drop pause/revocation/spend/nonces " +
        "(fresh-compile rotation). Name predecessorPolicyHash to inherit/reset, or present an issuer-signed " +
        "freshStartAck naming this policy for a genuinely fresh start");
  }
  #freshStartProblem(env: Signed<FreshStartDoc>): string | null {
    try {
      const snap = snapshotFreeze(env);
      const problem = signedEnvelopeProblem(snap, DOMAINS.freshStart, "fresh-start ack");
      if (problem) return problem;
      const doc = snap.doc;
      const strict = strictKeys(doc, ["v","issuer","policyHash","issuedAt"], "fresh-start ack doc");
      if (strict) return strict;
      if (doc.v !== 1 || doc.issuer !== this.#policy.doc.issuer) return "fresh-start ack issuer mismatch";
      if (doc.policyHash !== this.#policy.policyHash) return "fresh-start ack does not name this policy";
      if (!Number.isSafeInteger(doc.issuedAt) ||
          doc.issuedAt < this.#policy.doc.issuedAt - this.#policy.doc.approvalMaxAgeMs ||
          doc.issuedAt > this.#policy.doc.issuedAt + this.#policy.doc.approvalMaxAgeMs)
        return "fresh-start ack is stale or future-dated relative to the policy";
      if (snap.signer !== doc.issuer) return "fresh-start ack signer label does not match issuer";
      if (snap.publicKeyHex !== this.#policy.issuerPublicKeyHex ||
          !verifyDoc(this.#policy.issuerPublicKeyHex, DOMAINS.freshStart, doc, snap.signatureHex))
        return "fresh-start ack signature does not verify for the issuer";
      return null;
    } catch (e) { return `fresh-start ack malformed: ${errorText(e)}`; }
  }
  /** TEST-ONLY unsigned replay gate. Clearly named, separate from the
   * production constructor: there is no public flag that makes an
   * allowing gate unsigned. Receipts are marked "unsigned-test" with an
   * empty signature; verifyApprovalLog/verifyBundle reject them by
   * default. Use only to reproduce a disclosed bundle decision offline. */
  static forUnsignedReplay_TEST_ONLY(policy: CompiledPolicy, opts: GateOptions = {}): ApprovalGate {
    return new ApprovalGate(policy, opts, UNSIGNED_REPLAY_TOKEN);
  }
  get unsignedTestOnly(): boolean { return this.#unsignedTest; }
  #successorResetProblem(env: Signed<SuccessorResetDoc>, predecessor: string): string | null {
    try {
      const snap = snapshotFreeze(env);
      const problem = signedEnvelopeProblem(snap, DOMAINS.successorReset, "successor reset ack");
      if (problem) return problem;
      const doc = snap.doc;
      const strict = strictKeys(doc, ["v","issuer","predecessorPolicyHash","successorPolicyHash","issuedAt"], "successor reset ack doc");
      if (strict) return strict;
      if (doc.v !== 1 || doc.issuer !== this.#policy.doc.issuer) return "reset ack issuer mismatch";
      if (doc.predecessorPolicyHash !== predecessor) return "reset ack does not name the predecessor policy";
      if (doc.successorPolicyHash !== this.#policy.policyHash) return "reset ack does not name this successor policy";
      if (!Number.isSafeInteger(doc.issuedAt) ||
          doc.issuedAt < this.#policy.doc.issuedAt - this.#policy.doc.approvalMaxAgeMs ||
          doc.issuedAt > this.#policy.doc.issuedAt + this.#policy.doc.approvalMaxAgeMs)
        return "reset ack is stale or future-dated relative to the successor policy";
      if (snap.signer !== doc.issuer) return "reset ack signer label does not match issuer";
      if (snap.publicKeyHex !== this.#policy.issuerPublicKeyHex ||
          !verifyDoc(this.#policy.issuerPublicKeyHex, DOMAINS.successorReset, doc, snap.signatureHex))
        return "reset ack signature does not verify for the issuer";
      return null;
    } catch (e) { return `reset ack malformed: ${errorText(e)}`; }
  }
  get storeLabel(): string { return this.#store.label; }
  get policyHash(): string { return this.#policy.policyHash; }
  get compiledPolicy(): CompiledPolicy { return this.#policy; }
  /** Non-null when checker/session key material is malformed or wrong;
   * evaluate halts (checker) or cannot mint session proofs (session). */
  get keyProblem(): string | null {
    return this.#checkerKeyProblem ?? this.#sessionKeyProblem;
  }
  /** Retained receipts, deep-frozen. FAIL CLOSED (phone audit): a
   * corrupt/unreadable store THROWS instead of returning [] — an empty
   * default silently presents a wiped log as a fresh gate. */
  get receipts(): ApprovalReceipt[] {
    try {
      return Object.freeze(this.#store.snapshot(this.#policy.policyHash).receipts.map((r) => deepFreeze(r))) as ApprovalReceipt[];
    } catch (e) {
      throw new Error(`gate receipts unavailable (store refused; fail closed): ${errorText(e)}`);
    }
  }
  get paused(): boolean {
    if (this.#policy.doc.paused === true) return true;
    try { return this.#store.snapshot(this.#policy.policyHash).paused; }
    catch { return true; } // corrupt store: fail closed
  }
  toolRegistration(tool: string): ToolRegistration | undefined { return this.#policy.toolsByName.get(tool); }
  /** Runtime admin state (pause / capability / approver revocations)
   * without audit-export material. Autonomous execute() consults this
   * so a pending execution token dies when the gate is paused or its
   * approver/capability is revoked after allow (reverse-audit pass 2).
   * Corrupt store fails closed (paused true, revocations unknown-empty
   * is NOT claimed: callers must treat paused as the stop). */
  runtimeRevocations(): { paused: boolean; revokedCaps: string[]; revokedApprovers: string[] } {
    try {
      const st = this.#store.snapshot(this.#policy.policyHash);
      return { paused: this.#policy.doc.paused === true || st.paused,
        revokedCaps: [...st.revokedCaps], revokedApprovers: [...st.revokedApprovers] };
    } catch { return { paused: true, revokedCaps: [], revokedApprovers: [] }; }
  }
  /** Raw clock, strictly validated: throwing/non-integer/string clocks
   * yield NaN (callers halt/not-ok), never a silent Date.now fallback. */
  private now(): number {
    try {
      const v: unknown = this.#nowFn();
      return typeof v === "number" && Number.isSafeInteger(v) ? v : NaN;
    } catch { return NaN; }
  }
  private fallbackTime(): number {
    try {
      const hw = this.#store.snapshot(this.#policy.policyHash).highWaterMs;
      return Number.isSafeInteger(hw) && hw > 0 ? hw : this.#policy.doc.issuedAt;
    } catch { return this.#policy.doc.issuedAt; }
  }

  /* Signed admin only. No public pause/unpause/revoke/seed reset.
   * L3: admin windows decide at monotonic time max(now, highWaterMs), so
   * clock rollback cannot resurrect an expired admin doc. Sole exception:
   * issuer clock_recovery, whose window is checked at raw now because its
   * purpose is repairing a poisoned high-water mark; it is issuer-only,
   * nonce-burned, and signalled in the next receipt.
   * L4: a runtime-revoked approver loses admin authority too (checked
   * inside the transaction against live state).
   * N1 (RA pass3): advancing the recovery floor is the dangerous step.
   * clock_checkpoint always requires a named-approver co-signature over
   * the explicit floor target + CLOCK_FLOOR_WARNING_ACK; an issuer-only
   * checkpoint (the automated host-clock path) is refused, so a
   * checkpoint signed during clock poison cannot floor logical time,
   * prune spend, refill caps, or block recovery. clock_recovery
   * requires the same dual signature when its target advances the
   * floor beyond floor + maxFutureSkewMs. */
  private admin(env: Signed<AdminDoc>, action: AdminDoc["action"], target: string | null,
    coSignature?: Signed<ClockFloorCoSignDoc>): { ok: boolean; reason: string } {
    try {
      const snap = snapshotFreeze(env);
      const problem = signedEnvelopeProblem(snap, DOMAINS.admin, "admin doc");
      if (problem) return { ok: false, reason: problem };
      const doc = snap.doc;
      const strict = strictKeys(doc, ["v","action","target","policyHash","nonce","issuedAt","expiresAt","warningAck"], "admin doc");
      if (strict) return { ok: false, reason: strict };
      if (doc.v !== 1 || doc.action !== action || doc.target !== target) return { ok: false, reason: "admin doc action/target mismatch" };
      if (doc.policyHash !== this.#policy.policyHash) return { ok: false, reason: "admin doc policy mismatch" };
      const rawNow = this.now();
      if (!Number.isSafeInteger(rawNow)) return { ok: false, reason: "clock invalid: admin refused" };
      if (!isCleanString(doc.nonce) || !Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
          doc.expiresAt - doc.issuedAt > this.#policy.doc.approvalMaxAgeMs || doc.expiresAt <= doc.issuedAt)
        return { ok: false, reason: "admin doc window/nonce invalid" };
      const isIssuer = snap.publicKeyHex === this.#policy.issuerPublicKeyHex &&
        verifyDoc(this.#policy.issuerPublicKeyHex, DOMAINS.admin, doc, snap.signatureHex);
      const approver = [...this.#policy.approversByName.values()].find((a) => a.publicKeyHex === snap.publicKeyHex && !a.revoked);
      const isApprover = !!approver && verifyDoc(approver.publicKeyHex, DOMAINS.admin, doc, snap.signatureHex);
      if ((action === "unpause" || action === "revoke_approver" ||
           action === "clock_recovery" || action === "prune_receipts" ||
           action === "clock_checkpoint") && !isIssuer)
        return { ok: false, reason: `${action} requires the issuer signature (approvers may pause/revoke capabilities only)` };
      if (!isIssuer && !isApprover) return { ok: false, reason: "admin signature does not verify for issuer or a named approver" };
      if (action === "clock_recovery") {
        if (doc.issuedAt > rawNow || rawNow > doc.expiresAt)
          return { ok: false, reason: "clock_recovery window invalid at raw clock" };
        if (target === null || !/^(0|[1-9][0-9]*)$/.test(target) ||
            !Number.isSafeInteger(Number(target)) || Number(target) < this.#policy.doc.issuedAt)
          return { ok: false, reason: "clock_recovery target must be a safe-integer ms time at/after policy issuance" };
      }
      if (action === "prune_receipts" && (target === null || !isHex64(target)))
        return { ok: false, reason: "prune_receipts target must be the head hash to prune through (hex64)" };
      if (action === "clock_checkpoint") {
        if (target === null || !/^(0|[1-9][0-9]*)$/.test(target) ||
            !Number.isSafeInteger(Number(target)) || Number(target) < this.#policy.doc.issuedAt ||
            Number(target) > rawNow)
          return { ok: false, reason: "clock_checkpoint target must be a safe-integer ms time at/after policy issuance and not ahead of the raw clock (signers attest the clock was sane through that explicit time)" };
        if (doc.warningAck !== CLOCK_FLOOR_WARNING_ACK)
          return { ok: false, reason: "clock_checkpoint requires the exact CLOCK_FLOOR_WARNING_ACK in the issuer doc (explicit floor value + permanent-floor warning acknowledgement); automated host-clock checkpointing is refused" };
      }
      if (doc.warningAck !== undefined && action !== "clock_checkpoint" && action !== "clock_recovery")
        return { ok: false, reason: "warningAck is only valid on clock_checkpoint / clock_recovery admin docs" };
      if (doc.warningAck !== undefined && doc.warningAck !== CLOCK_FLOOR_WARNING_ACK)
        return { ok: false, reason: "warningAck does not match CLOCK_FLOOR_WARNING_ACK exactly" };
      // Approver co-signature (structure/signature here; runtime
      // revocation + window-at-decision-time inside the transaction).
      let coSigner: { name: string; issuedAt: number; expiresAt: number } | null = null;
      if (coSignature !== undefined) {
        if (action !== "clock_checkpoint" && action !== "clock_recovery")
          return { ok: false, reason: "co-signature is only valid for clock_checkpoint / clock_recovery" };
        const coSnap = snapshotFreeze(coSignature);
        const coProblem = signedEnvelopeProblem(coSnap, DOMAINS.admin, "clock floor co-signature");
        if (coProblem) return { ok: false, reason: coProblem };
        const co = coSnap.doc;
        const coStrict = strictKeys(co, ["v","action","approver","policyHash","target","adminNonce",
          "warningAck","issuedAt","expiresAt"], "clock floor co-signature doc");
        if (coStrict) return { ok: false, reason: coStrict };
        const named = typeof co.approver === "string"
          ? this.#policy.approversByName.get(co.approver) : undefined;
        if (co.v !== 1 || co.action !== `${action}_cosign` ||
            co.policyHash !== this.#policy.policyHash || co.target !== target ||
            co.adminNonce !== doc.nonce || co.warningAck !== CLOCK_FLOOR_WARNING_ACK ||
            !named || named.revoked || named.publicKeyHex !== coSnap.publicKeyHex ||
            coSnap.publicKeyHex === this.#policy.issuerPublicKeyHex ||
            !Number.isSafeInteger(co.issuedAt) || !Number.isSafeInteger(co.expiresAt) ||
            co.expiresAt <= co.issuedAt ||
            co.expiresAt - co.issuedAt > this.#policy.doc.approvalMaxAgeMs ||
            !verifyDoc(named.publicKeyHex, DOMAINS.admin, co, coSnap.signatureHex))
          return { ok: false, reason: "clock floor co-signature does not verify as a named non-revoked approver (distinct from issuer) signing the explicit floor target, issuer nonce, and warning ack for this policy" };
        coSigner = { name: named.name, issuedAt: co.issuedAt, expiresAt: co.expiresAt };
      }
      // Pre-revoke of a nonexistent approver is refused (RA pass2
      // residual): a typo'd revoke must not silently succeed while the
      // real approver stays live, and a future approver reusing the
      // name must not arrive pre-revoked.
      if (action === "revoke_approver" &&
          (target === null || !this.#policy.approversByName.has(target)))
        return { ok: false, reason: `revoke_approver target "${target ?? ""}" is not a named approver in the signed policy (pre-revoke/typo refused)` };
      return this.#store.transact(this.#policy.policyHash, (state) => {
        if (state.sealedBySuccessor && action !== "prune_receipts")
          return { ok: false, reason: `policy partition is sealed by successor ${state.sealedBySuccessor.slice(0, 12)}...; predecessor admin refused (archival prune_receipts only)` };
        const floor = Math.max(state.recoveryFloorMs || 0, this.#policy.doc.issuedAt);
        const decisionNow = action === "clock_recovery"
          ? rawNow : Math.max(rawNow, state.highWaterMs, state.recoveryFloorMs || 0);
        if (action !== "clock_recovery" &&
            (doc.issuedAt > decisionNow || decisionNow > doc.expiresAt))
          return { ok: false, reason: "admin doc expired/future at monotonic decision time (clock rollback cannot resurrect it)" };
        if (!isIssuer && approver && state.revokedApprovers.includes(approver.name))
          return { ok: false, reason: `approver ${approver.name} is runtime-revoked and has no admin authority` };
        const key = `${snap.publicKeyHex}:${doc.nonce}`;
        if (state.adminNonces.includes(key)) return { ok: false, reason: "admin nonce replay" };
        if (action === "clock_recovery" && Number(target) < floor)
          return { ok: false, reason: `clock_recovery target ${target} is below the recovery floor ${floor}; recovery cannot rewind past the floor (pruned records could otherwise revive)` };
        if (action === "clock_checkpoint" && Number(target) <= floor)
          return { ok: false, reason: `clock_checkpoint target ${target} does not advance the recovery floor ${floor}` };
        // N1 floor-advance fence. lastCommitted is the high-water mark
        // (ratchet commits can poison it, so it is NOT the bound anchor;
        // the floor is). Checkpoint: dual signature always. Recovery:
        // dual signature when advancing the floor beyond one skew step.
        if (action === "clock_checkpoint" && !coSigner)
          return { ok: false, reason: `clock_checkpoint advancing the recovery floor ${floor} to ${target} requires a dual issuer+approver co-signature with the explicit floor value and warning ack; issuer-only/automated host-clock checkpoint refused (a checkpoint signed during clock poison must not floor logical time, prune spend, refill caps, or block recovery)` };
        if (action === "clock_recovery" && Number(target) > floor + this.#maxFutureSkewMs &&
            (doc.warningAck !== CLOCK_FLOOR_WARNING_ACK || !coSigner))
          return { ok: false, reason: `clock_recovery target ${target} advances the recovery floor ${floor} by more than maxFutureSkewMs (${this.#maxFutureSkewMs}); that requires the warning ack plus a dual issuer+approver co-signature (recovery must not be a checkpoint substitute at a poisoned time)` };
        if (coSigner) {
          if (state.revokedApprovers.includes(coSigner.name))
            return { ok: false, reason: `co-signing approver ${coSigner.name} is runtime-revoked and cannot co-sign a floor advance` };
          if (coSigner.issuedAt > decisionNow || decisionNow > coSigner.expiresAt)
            return { ok: false, reason: "clock floor co-signature expired/future at decision time" };
        }
        if (action === "prune_receipts") {
          const idx = state.receipts.findIndex((r) => receiptLeaf(r).toString("hex") === target);
          if (idx < 0) return { ok: false, reason: "prune_receipts head hash not in retained receipts (nothing pruned)" };
          state.receipts = state.receipts.slice(idx + 1);
          state.checkpointPrevHash = target!;
        }
        state.adminNonces.push(key);
        state.burnedAt[`admin:${key}`] = decisionNow;
        if (action === "pause") state.paused = true;
        if (action === "unpause") state.paused = false;
        if (action === "revoke_capability" && target && !state.revokedCaps.includes(target)) state.revokedCaps.push(target);
        if (action === "revoke_approver" && target && !state.revokedApprovers.includes(target)) state.revokedApprovers.push(target);
        if (action === "clock_recovery") {
          state.highWaterMs = Number(target);
          state.recoveryFloorMs = Math.max(floor, Number(target));
          state.pendingClockRecovery = snap;
        }
        if (action === "clock_checkpoint") state.recoveryFloorMs = Number(target);
        this.#ensureGenesis(state, decisionNow);
        // Other admin actions do not advance highWaterMs: the next
        // receipt stateHash must stay reproducible from the log alone.
        return { ok: true, reason: `${action} applied` };
      });
    } catch (e) { return { ok: false, reason: `admin malformed: ${errorText(e)}` }; }
  }
  /** Create the signed genesis marker on first committed decision/admin
   * success. Never at construction. Unsigned replay / invalid checker
   * cannot sign it, so such partitions carry no inheritance proof. */
  #ensureGenesis(state: PolicyState, at: number): void {
    if (state.genesis || this.#unsignedTest || !this.#checkerKey || this.#checkerKeyProblem) return;
    const doc = { policyHash: this.#policy.policyHash,
      checkerPublicKeyHex: this.#checkerKey.publicKeyHex, at };
    state.genesis = { ...doc,
      signatureHex: signDoc(this.#checkerKey, DOMAINS.genesis, doc) };
  }
  pause(env: Signed<AdminDoc>) { return this.admin(env, "pause", null); }
  unpauseRuntime(env: Signed<AdminDoc>) { return this.admin(env, "unpause", null); }
  revokeCapability(id: string, env: Signed<AdminDoc>) { return this.admin(env, "revoke_capability", id); }
  revokeApprover(name: string, env: Signed<AdminDoc>) { return this.admin(env, "revoke_approver", name); }
  /** Issuer-signed clock recovery: set the high-water mark to targetMs
   * and raise the recovery floor to it. Target below the floor is
   * refused. A target advancing the floor by more than maxFutureSkewMs
   * additionally requires the warning ack in the issuer doc plus an
   * approver co-signature (coSignature) over the explicit target, so
   * recovery cannot floor a poisoned time on the issuer signature
   * alone. Pruning retention is bounded by the floor (records a
   * recovery could make live again are never pruned; admin nonces are
   * retained for the policy lifetime), spend events at poisoned future
   * times still count in windows (no upper bound), and caps are
   * computed at monotonic logical time max(now, highWater, floor) —
   * so a stepwise clock ratchet + pruning + recovery cannot refill
   * caps or resurrect burned nonces (RA pass2 M1, pass3 N1). */
  recoverClock(targetMs: number, env: Signed<AdminDoc>,
    coSignature?: Signed<ClockFloorCoSignDoc>) {
    return this.admin(env, "clock_recovery", String(targetMs), coSignature);
  }
  /** Dual-signed clock checkpoint: issuer doc (with the exact
   * CLOCK_FLOOR_WARNING_ACK) + named-approver co-signature, both over
   * the explicit floor targetMs, attesting the clock was sane through
   * that time against an independent time source. Issuer-only
   * checkpointing — including any automation reading the host clock —
   * is refused (RA pass3 N1). Only after a checkpoint may pruning
   * remove spend/nonce records that no recovery at/above the floor
   * could make live again. Never automate this from the host clock. */
  checkpointClock(targetMs: number, env: Signed<AdminDoc>,
    coSignature?: Signed<ClockFloorCoSignDoc>) {
    return this.admin(env, "clock_checkpoint", String(targetMs), coSignature);
  }
  /** Issuer-signed receipt pruning through a checkpoint head hash. Host
   * MUST first archive the checkpoint (exportCheckpoint: head pin +
   * initial state) and the pruned log segment; suffix verification then
   * needs that archived pin/state. Pruning without archiving destroys
   * auditability by design of the operator, not silently by the gate. */
  pruneReceiptsThrough(headHash: string, env: Signed<AdminDoc>) {
    return this.admin(env, "prune_receipts", headHash);
  }

  /** Safe-retention pruning, run inside the decision transaction
   * (RA pass2 M1). Retention is bounded by the recovery floor, not by
   * decision time: a stepwise clock ratchet can push decision time
   * arbitrarily far, and a later issuer recovery must not revive
   * pruned authority. Therefore:
   * - Spend events prune only when at <= floor - maxWindow: at every
   *   logical time >= floor (recovery target and decision time are
   *   both floored) the event is outside every sliding window.
   * - Approval/cert/presenter nonces prune only when
   *   burnedAt + approvalMaxAgeMs < floor: every replayable doc window
   *   is bounded by approvalMaxAgeMs from issuance and burn >= issuance,
   *   so the doc is expired at every logical time >= floor.
   * - Admin nonces and call ids are NEVER time-pruned: retained for
   *   the policy lifetime and inherited by successors.
   * The floor starts at policy issuance and advances only by a
   * dual-signed clock_checkpoint or a clock_recovery (dual-signed when
   * it advances the floor by more than maxFutureSkewMs; N1). Until a
   * dual checkpoint lands,
   * effectively nothing prunes — that is the safe bound, stated plain.
   * Pruned commitments are queued and signalled in the next receipt. */
  private pruneState(state: PolicyState, now: number): void {
    void now;
    const floor = Math.max(state.recoveryFloorMs || 0, this.#policy.doc.issuedAt);
    let maxWindowSec = 3600;
    for (const rule of this.#policy.doc.rules)
      if (rule.periodSeconds) maxWindowSec = Math.max(maxWindowSec, rule.periodSeconds);
    if (this.#policy.doc.globalPeriodSeconds)
      maxWindowSec = Math.max(maxWindowSec, this.#policy.doc.globalPeriodSeconds);
    const spendCutoff = floor - maxWindowSec * 1000;
    const keptSpend: SpendEvent[] = [];
    for (const e of state.spendEvents) {
      if (e.at <= spendCutoff)
        state.pendingPrunedSpendCommitments.push(spendCommitmentOf(e, this.#salt));
      else keptSpend.push(e);
    }
    state.spendEvents = keptSpend;
    const nonceCutoff = floor - this.#policy.doc.approvalMaxAgeMs;
    const pruneList = (list: string[], kind: "approval" | "cert" | "presenter"): string[] =>
      list.filter((key) => {
        const burnedAt = state.burnedAt[`${kind}:${key}`];
        if (burnedAt !== undefined && burnedAt < nonceCutoff) {
          state.pendingPrunedBurnHashes.push(burnHashOf(kind, key, this.#salt));
          delete state.burnedAt[`${kind}:${key}`];
          return false;
        }
        return true;
      });
    state.nonces = pruneList(state.nonces, "approval");
    state.certNonces = pruneList(state.certNonces, "cert");
    state.presenterNonces = pruneList(state.presenterNonces, "presenter");
    // adminNonces + calls: policy-lifetime retention, never pruned.
  }

  private allowanceHash(state: PolicyState, action: string, now: number): string {
    const rule = this.#policy.rulesByAction.get(action);
    return hashJson({
      policyHash: this.#policy.policyHash, action,
      paused: state.paused || this.#policy.doc.paused === true,
      revokedCaps: [...state.revokedCaps].sort(), revokedApprovers: [...state.revokedApprovers].sort(),
      spent: rule?.periodLimit ? windowSum(state.spendEvents, action, rule.periodSeconds!, now).toString() : "0",
      periodLimit: rule?.periodLimit ?? null,
      calls: rule?.periodSeconds ? windowCount(state.spendEvents, action, rule.periodSeconds, now) : 0,
      globalSpent: this.#policy.doc.globalPeriodLimit
        ? windowSum(state.spendEvents, null, this.#policy.doc.globalPeriodSeconds!, now).toString() : "0",
      globalPeriodLimit: this.#policy.doc.globalPeriodLimit ?? null,
    });
  }
  /** Allowance commitment for certificate issuance. FAIL CLOSED
   * (phone audit): a corrupt/unreadable store THROWS instead of
   * returning the zero hash — a zero default would mint certificates
   * bound to a fabricated empty allowance. */
  allowanceHashFor(action: string): string {
    try {
      const s = this.#store.snapshot(this.#policy.policyHash);
      const raw = this.now();
      return this.allowanceHash(s, action, Math.max(
        Number.isSafeInteger(raw) ? raw : 0, s.highWaterMs,
        s.recoveryFloorMs || 0));
    } catch (e) {
      throw new Error(`gate allowanceHashFor unavailable (store refused; fail closed): ${errorText(e)}`);
    }
  }
  /** Spend events snapshot for bundle export (read-only). FAIL CLOSED
   * (phone audit): a corrupt/unreadable store THROWS instead of
   * returning [] — an empty default under-reports spend to the
   * autonomous combined-cap accounting that consumes this. */
  spendEventsSnapshot(): SpendEvent[] {
    try { return this.#store.snapshot(this.#policy.policyHash).spendEvents; }
    catch (e) {
      throw new Error(`gate spendEventsSnapshot unavailable (store refused; fail closed): ${errorText(e)}`);
    }
  }
  /** Pre-decision state export for bundle construction. Call BEFORE evaluate;
   * the signed receipt stateHash binds whatever prior state is claimed. */
  /** Audit export: includes the commitment salt — sensitive, bundle-only
   * disclosure. Do not log or share outside an opted-in audit bundle. */
  exportState(): { priorSpendEvents: SpendEvent[]; commitmentSalt: string; priorState: {
    paused: boolean; revokedCaps: string[]; revokedApprovers: string[];
    spentNonces: string[]; spentCalls: string[]; spentCertNonces: string[];
    spentPresenterNonces: string[]; spentAdminNonces: string[]; highWaterMs: number;
    burnedAt: Record<string, number>; pendingPrunedBurnHashes: string[];
    pendingPrunedSpendCommitments: string[];
    pendingClockRecovery?: Signed<AdminDoc>; headHash: string;
    recoveryFloorMs: number; refusalWindowStart: number; refusalCount: number;
    sealedBySuccessor?: string } } {
    const s = this.#store.snapshot(this.#policy.policyHash);
    return { priorSpendEvents: s.spendEvents, commitmentSalt: this.#salt,
      priorState: { paused: s.paused,
      revokedCaps: s.revokedCaps, revokedApprovers: s.revokedApprovers, spentNonces: s.nonces,
      spentCalls: s.calls, spentCertNonces: s.certNonces, spentPresenterNonces: s.presenterNonces,
      spentAdminNonces: s.adminNonces, highWaterMs: s.highWaterMs, burnedAt: s.burnedAt,
      pendingPrunedBurnHashes: s.pendingPrunedBurnHashes,
      pendingPrunedSpendCommitments: s.pendingPrunedSpendCommitments,
      ...(s.pendingClockRecovery ? { pendingClockRecovery: s.pendingClockRecovery } : {}),
      headHash: s.headHash, recoveryFloorMs: s.recoveryFloorMs || 0,
      refusalWindowStart: s.refusalWindowStart || 0, refusalCount: s.refusalCount || 0,
      ...(s.sealedBySuccessor ? { sealedBySuccessor: s.sealedBySuccessor } : {}) } };
  }
  /** Initial-state pin in exactly the shape verifyApprovalLog accepts
   * (exportState().priorState is the bundle shape; do not confuse them). */
  /** Includes the commitment salt (audit disclosure): the verifier needs
   * it to hash initial plaintext state into salted commitments. Handle
   * as sensitive audit material, like the bundle. */
  exportInitialState(): { nonces: string[]; certNonces: string[]; calls: string[];
    presenterNonces: string[]; spendEvents: SpendEvent[]; highWaterMs: number;
    prevReceiptHash: string; commitmentSalt: string } {
    const s = this.#store.snapshot(this.#policy.policyHash);
    return { nonces: s.nonces, certNonces: s.certNonces, calls: s.calls,
      presenterNonces: s.presenterNonces, spendEvents: s.spendEvents,
      highWaterMs: s.highWaterMs, prevReceiptHash: s.headHash,
      commitmentSalt: this.#salt };
  }
  /** Checkpoint for receipt pruning: archive this (plus the current log)
   * BEFORE pruneReceiptsThrough; suffix logs verify against it. */
  exportCheckpoint(): { headHash: string; initialState: ReturnType<ApprovalGate["exportInitialState"]> } {
    const initialState = this.exportInitialState();
    return { headHash: initialState.prevReceiptHash, initialState };
  }

  evaluate(proposalIn: unknown, presentedIn: unknown = {}): GateResult {
    const rawNow = this.now();
    let proposal: Proposal | null = null;
    let presented: Presented = {};
    let intakeProblem: string | null = null;
    const stripTopUndefined = (o: object) => {
      const out: Record<string, unknown> = {};
      for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(o))) {
        if (!d.get && !d.set && d.value === undefined) continue;
        Object.defineProperty(out, k, d);
      }
      return out;
    };
    try {
      if (!proposalIn || typeof proposalIn !== "object" || Array.isArray(proposalIn))
        intakeProblem = "proposal missing or not an object";
      else proposal = snapshotFreeze(stripTopUndefined(proposalIn)) as Proposal;
    } catch (e) { intakeProblem = `proposal snapshot refused: ${errorText(e)}`; }
    if (!intakeProblem) {
      try {
        if (presentedIn === null || presentedIn === undefined) presented = {};
        else if (typeof presentedIn !== "object" || Array.isArray(presentedIn))
          intakeProblem = "presented docs malformed";
        else {
          presented = snapshotFreeze(stripTopUndefined(presentedIn)) as Presented;
          for (const k of PRESENTED_KEYS)
            if ((presented as Record<string, unknown>)[k] === null)
              intakeProblem = `presented.${k} is null (omit the field instead; null presented docs halt consistently)`;
          const strict = intakeProblem ? null : strictKeys(presented, PRESENTED_KEYS, "presented");
          if (strict) intakeProblem = strict;
          else if (presented.evidence !== undefined && !Array.isArray(presented.evidence))
            intakeProblem = "evidence must be a list";
          else if (presented.capabilityChain !== undefined && !Array.isArray(presented.capabilityChain))
            intakeProblem = "capabilityChain must be a list";
        }
      } catch (e) { intakeProblem = `presented snapshot refused: ${errorText(e)}`; }
    }
    const auditPayload = this.#auditPayloadFor(proposal, presented);
    if (this.#checkerKeyProblem) {
      // K7: halt verdict with reason, no state touched, nothing burned,
      // unsigned synthetic receipt (a bad key cannot sign). Never throws.
      const at = Number.isSafeInteger(rawNow) ? rawNow : this.fallbackTime();
      const receipt = this.syntheticReceipt(proposal, presented, at,
        `checker key material invalid: ${this.#checkerKeyProblem}; halted, no state committed`);
      return { verdict: "halt_unknown", tier: 4, reason: receipt.reason,
        reasonCode: "checker_key_invalid", payloadHash: receipt.payloadHash,
        receipt, proposalSnapshot: proposal,
        ...(auditPayload ? { auditPayload } : {}) };
    }
    try {
      return this.#store.transact(this.#policy.policyHash, (state) => {
        const floor = state.recoveryFloorMs || 0;
        if (state.sealedBySuccessor) {
          const at = Math.max(Number.isSafeInteger(rawNow) ? rawNow : 0,
            state.highWaterMs, floor, this.#policy.doc.issuedAt);
          return this.finish(state, proposal, presented, at, "halt_unknown", 4,
            "policy_superseded",
            "policy partition is sealed by its successor; predecessor decisions halt (concurrent predecessor fenced)", {});
        }
        if (!Number.isSafeInteger(rawNow)) {
          const at = Math.max(state.highWaterMs, floor, this.#policy.doc.issuedAt);
          return this.finish(state, proposal, presented, at, "halt_unknown", 4,
            "clock_invalid", "host clock is invalid (throwing/non-integer); halted, nothing burned", {});
        }
        if (state.highWaterMs > 0 && rawNow > state.highWaterMs + this.#maxFutureSkewMs) {
          return this.finish(state, proposal, presented,
            Math.max(state.highWaterMs, floor),
            "halt_unknown", 4, "clock_future_skew",
            "host clock is ahead of the high-water mark beyond the configured future-skew bound; halted without advancing the high-water mark (issuer clock_recovery admin doc is the recovery path)", {});
        }
        // Monotonic logical time: caps/windows/expiry all decide here.
        const decisionNow = Math.max(rawNow, state.highWaterMs, floor);
        this.pruneState(state, decisionNow);
        return this.evaluateIn(state, proposal, presented, intakeProblem, decisionNow);
      });
    } catch (e) {
      if (e instanceof RefusalRateLimitError) {
        const at = Number.isSafeInteger(rawNow) ? rawNow : this.fallbackTime();
        const receipt = this.syntheticReceipt(proposal, presented, at,
          "non-allow receipt rate limit reached for this logical hour; halted without committing a receipt (receipt-spam bound)",
          "refusal_rate_limited");
        return { verdict: "halt_unknown", tier: 4, reason: receipt.reason,
          reasonCode: "refusal_rate_limited", payloadHash: receipt.payloadHash,
          receipt, proposalSnapshot: proposal,
          ...(auditPayload ? { auditPayload } : {}) };
      }
      // Last-resort halt: state was rolled back by the store transaction.
      try {
        return this.#store.transact(this.#policy.policyHash, (state) => {
          const at = Math.max(Number.isSafeInteger(rawNow) ? rawNow : 0,
            state.highWaterMs, state.recoveryFloorMs || 0, this.#policy.doc.issuedAt);
          return this.finish(state, proposal, presented, at,
            "halt_unknown", 4, "internal_halt",
            `checker halted on internal error, no state committed: ${errorText(e)}`, {});
        });
      } catch {
        const at = Number.isSafeInteger(rawNow) ? rawNow : this.fallbackTime();
        const receipt = this.syntheticReceipt(proposal, presented, at, `checker halted: ${errorText(e)}`);
        return { verdict: "halt_unknown", tier: 4, reason: receipt.reason, reasonCode: "internal_halt",
          payloadHash: receipt.payloadHash, receipt, proposalSnapshot: proposal,
          ...(auditPayload ? { auditPayload } : {}) };
      }
    }
  }

  #auditPayloadFor(proposal: Proposal | null, presented: Presented): AuditPayload | undefined {
    if (!this.#includeAuditPayload || !proposal) return undefined;
    return {
      commitmentSalt: this.#salt,
      proposal,
      ...(presented.capabilityChain ? { capabilityChain: presented.capabilityChain } : {}),
      ...(presented.approvalToken ? { approvalToken: presented.approvalToken } : {}),
      ...(presented.certificate ? { certificate: presented.certificate } : {}),
      ...(presented.evidence ? { evidence: presented.evidence } : {}),
      ...(presented.presenterProof ? { presenterProof: presented.presenterProof } : {}),
    };
  }
  private syntheticReceipt(proposal: Proposal | null, presented: Presented, now: number,
    reason: string, reasonCode = "internal_halt"): ApprovalReceipt {
    let payloadHash = hashJson({ unhashable: true });
    try { if (proposal) payloadHash = actionHashOf(proposal); } catch { /* keep */ }
    let argsHash = GENESIS;
    try { if (proposal) argsHash = hashJson(proposal.args); } catch { /* genesis */ }
    let presentationHash = GENESIS;
    try { presentationHash = presentationHashOf(presented); } catch { /* genesis */ }
    // Synthetic halt receipts are never committed and never marked
    // signed (RA pass2 residual: checker-invalid receipt carried
    // receiptMark "signed" with an empty signature).
    return {
      v: 3 as const, kind: "approval" as const,
      receiptMark: (this.#unsignedTest ? "unsigned-test" : "unsigned-halt") as
        "unsigned-test" | "unsigned-halt",
      agentId: typeof proposal?.agentId === "string" ? proposal.agentId : "",
      callId: typeof proposal?.callId === "string" ? proposal.callId : "",
      startedAt: now, completedAt: now,
      tool: typeof proposal?.tool === "string" ? proposal.tool : "",
      action: typeof proposal?.action === "string" ? proposal.action : "",
      effect: typeof proposal?.effect === "string" ? proposal.effect : "unknown",
      effectiveEffects: [] as EffectClass[],
      verdict: "halt_unknown" as const, tier: 4 as const, reason, reasonCode,
      payloadHash, argsHash, policyHash: this.#policy.policyHash, presentationHash,
      evidenceHashes: [] as string[], allowanceHash: GENESIS,
      stateSnapshot: { paused: false, revokedCaps: [] as string[], revokedApprovers: [] as string[] },
      stateHash: stateHashOf({ nonces: [], certNonces: [], calls: [], presenterNonces: [],
        spendEvents: [] }, this.#salt),
      checkerPublicKeyHex: this.#policy.doc.checkerPublicKeyHex, prevReceiptHash: GENESIS,
      signatureHex: "",
    };
  }

  private finish(state: PolicyState, proposal: Proposal | null, presented: Presented, now: number,
    verdict: Verdict, tier: RiskTier, reasonCode: string, reason: string,
    extra: { approver?: string; nonce?: string; capabilityHash?: string;
      effectiveEffects?: EffectClass[]; commit?: () => void;
      burnHashes?: { approvalNonceHash?: string; certNonceHash?: string;
        presenterNonceHash?: string; callHash?: string; spendCommitment?: string };
      approvalRenderingHash?: string } = {}): GateResult {
    // Receipt-spam bound: non-allow receipts per rolling logical hour.
    let refusalWindowStart = state.refusalWindowStart || 0;
    let refusalCount = state.refusalCount || 0;
    if (verdict !== "allow") {
      if (refusalWindowStart === 0 || now >= refusalWindowStart + 3600_000) {
        refusalWindowStart = now; refusalCount = 0;
      }
      if (refusalCount >= this.#maxNonAllowReceiptsPerHour)
        throw new RefusalRateLimitError("non-allow receipt rate limit");
    }
    let payloadHash: string;
    try { payloadHash = proposal ? actionHashOf(proposal) : hashJson({ malformed: true }); }
    catch { payloadHash = hashJson({ unhashable: true }); }
    let argsHash = GENESIS;
    try { if (proposal) argsHash = hashJson(proposal.args); } catch { /* genesis */ }
    let presentationHash = GENESIS;
    try { presentationHash = presentationHashOf(presented); } catch { /* genesis */ }
    // Unhashable certificate (float/CR field) must still commit a signed
    // receipt; an unguarded hashJson here threw into internal_halt with
    // no receipt and bypassed the refusal counter (v0.7.5 RA).
    let certificateHash: string | undefined;
    try { if (presented.certificate) certificateHash = hashJson(presented.certificate); }
    catch { certificateHash = GENESIS; }
    const evidence = Array.isArray(presented.evidence) ? presented.evidence : [];
    const prunedBurnHashes = [...state.pendingPrunedBurnHashes];
    const prunedSpendCommitments = [...state.pendingPrunedSpendCommitments];
    const clockRecovery = state.pendingClockRecovery;
    const willSign = !!this.#checkerKey && !this.#checkerKeyProblem && !this.#unsignedTest;
    const unsigned = {
      v: 3 as const, kind: "approval" as const,
      receiptMark: (willSign ? "signed"
        : this.#unsignedTest ? "unsigned-test" : "unsigned-halt") as
        "signed" | "unsigned-test" | "unsigned-halt",
      agentId: typeof proposal?.agentId === "string" ? proposal.agentId : "",
      callId: typeof proposal?.callId === "string" ? proposal.callId : "",
      startedAt: now, completedAt: now,
      tool: typeof proposal?.tool === "string" ? proposal.tool : "",
      action: typeof proposal?.action === "string" ? proposal.action : "",
      effect: typeof proposal?.effect === "string" ? proposal.effect : "unknown",
      effectiveEffects: extra.effectiveEffects ?? [],
      verdict, tier, reason, reasonCode, payloadHash, argsHash,
      policyHash: this.#policy.policyHash, presentationHash,
      ...(extra.capabilityHash ? { capabilityHash: extra.capabilityHash } : {}),
      ...(certificateHash ? { certificateHash } : {}),
      evidenceHashes: evidence.map((e) => e?.hash).filter((h): h is string => typeof h === "string").sort(),
      allowanceHash: this.allowanceHash(state, typeof proposal?.action === "string" ? proposal.action : "", now),
      ...(extra.approver ? { approver: extra.approver } : {}),
      ...(extra.burnHashes?.approvalNonceHash ? { approvalNonceHash: extra.burnHashes.approvalNonceHash } : {}),
      ...(extra.burnHashes?.certNonceHash ? { certNonceHash: extra.burnHashes.certNonceHash } : {}),
      ...(extra.burnHashes?.presenterNonceHash ? { presenterNonceHash: extra.burnHashes.presenterNonceHash } : {}),
      ...(extra.burnHashes?.callHash ? { callHash: extra.burnHashes.callHash } : {}),
      ...(extra.burnHashes?.spendCommitment ? { spendCommitment: extra.burnHashes.spendCommitment } : {}),
      ...(typeof proposal?.recipient === "string"
        ? { recipientHash: saltedCommitmentOf("recipient", proposal.recipient, this.#salt) } : {}),
      ...(typeof proposal?.amount === "string"
        ? { amountHash: saltedCommitmentOf("amount", proposal.amount, this.#salt) } : {}),
      ...(typeof proposal?.mint === "string"
        ? { mintHash: saltedCommitmentOf("mint", proposal.mint, this.#salt) } : {}),
      ...(extra.approvalRenderingHash ? { approvalRenderingHash: extra.approvalRenderingHash } : {}),
      ...(proposal?.modelReceipt?.outputHash ? { modelOutputHash: proposal.modelReceipt.outputHash } : {}),
      ...(prunedBurnHashes.length ? { prunedBurnHashes } : {}),
      ...(prunedSpendCommitments.length ? { prunedSpendCommitments } : {}),
      ...(clockRecovery ? { clockRecovery } : {}),
      stateSnapshot: { paused: state.paused, revokedCaps: [...state.revokedCaps].sort(),
        revokedApprovers: [...state.revokedApprovers].sort() },
      stateHash: stateHashOf(state, this.#salt),
      checkerPublicKeyHex: this.#policy.doc.checkerPublicKeyHex,
      prevReceiptHash: state.headHash,
    };
    // Receipt fully built + signed BEFORE any state mutation (validate-then-commit).
    const signatureHex = willSign
      ? signDoc(this.#checkerKey!, DOMAINS.receipt, unsigned) : "";
    const receipt: ApprovalReceipt = deepFreeze({ ...unsigned, signatureHex });
    const leaf = receiptLeaf(receipt).toString("hex");
    if (extra.commit) extra.commit();
    if (verdict !== "allow") {
      state.refusalWindowStart = refusalWindowStart;
      state.refusalCount = refusalCount + 1;
    }
    this.#ensureGenesis(state, now);
    state.pendingPrunedBurnHashes = [];
    state.pendingPrunedSpendCommitments = [];
    delete state.pendingClockRecovery;
    state.highWaterMs = Math.max(state.highWaterMs, now);
    state.receipts.push(receipt);
    state.headHash = leaf;
    const auditPayload = this.#auditPayloadFor(proposal, presented);
    const result: GateResult = { verdict, tier, reason, reasonCode, payloadHash, receipt,
      proposalSnapshot: proposal, certificate: presented.certificate,
      ...(auditPayload ? { auditPayload } : {}) };
    if (verdict === "escalate" || verdict === "halt_unknown") {
      result.escalation = {
        approvers: [...this.#policy.approversByName.values()]
          .filter((a) => !a.revoked && !state.revokedApprovers.includes(a.name)).map((a) => a.name),
        payloadHash, policyHash: this.#policy.policyHash, tier, reason, reasonCode, proposal,
      };
    }
    return result;
  }

  private evaluateIn(state: PolicyState, proposal: Proposal | null, presented: Presented,
    intakeProblem: string | null, now: number): GateResult {
    const halt = (code: string, reason: string, effects: EffectClass[] = []) =>
      this.finish(state, proposal, presented, now, "halt_unknown", 4, code, reason, { effectiveEffects: effects });
    if (intakeProblem || !proposal) return halt("malformed_proposal", intakeProblem ?? "proposal missing");
    const strict = strictKeys(proposal, PROPOSAL_KEYS, "proposal");
    if (strict) return halt("malformed_proposal", strict);
    for (const f of ["agentId","callId","tool","action"] as const)
      if (!isCleanString(proposal[f])) return halt("malformed_proposal", `proposal ${f} must be a clean non-empty string`);
    if (!EFFECTS.includes(proposal.effect) || proposal.effect === "unknown")
      return halt("unknown_effect", `effect "${String(proposal.effect)}" is unknown; unknown halts (Tier 4)`);
    if (typeof proposal.args !== "object" || proposal.args === null || Array.isArray(proposal.args))
      return halt("malformed_args", "proposal args are not an object");
    if (proposal.irreversibleOnPerson !== undefined && typeof proposal.irreversibleOnPerson !== "boolean")
      return halt("malformed_proposal", "irreversibleOnPerson must be boolean (truthy strings do not route Tier 3)");
    if (proposal.recipient !== undefined && !isCleanString(proposal.recipient))
      return halt("malformed_recipient", "recipient must be a clean non-empty string");
    if (proposal.mint !== undefined && !isCleanString(proposal.mint))
      return halt("malformed_mint", "mint must be a clean non-empty string");
    const amount = proposal.amount === undefined ? undefined : parseAmount(proposal.amount);
    if (proposal.amount !== undefined && amount === null)
      return halt("malformed_amount", "amount is not a base-units integer string");
    if (proposal.modelReceipt !== undefined) {
      const problem = validateNeuronReceipt(proposal.modelReceipt);
      if (problem) return halt("malformed_model_receipt", `modelReceipt invalid: ${problem}`);
      if (proposal.modelReceipt.agentId !== proposal.agentId)
        return halt("malformed_model_receipt", "modelReceipt agentId does not match proposal agentId");
      if (proposal.modelReceipt.completedAt > now || proposal.modelReceipt.startedAt > now)
        return halt("malformed_model_receipt", "modelReceipt is future-dated");
      if (now - proposal.modelReceipt.completedAt > this.#policy.doc.approvalMaxAgeMs)
        return halt("malformed_model_receipt", "modelReceipt is stale beyond the approval freshness window");
    }
    if (now < this.#policy.doc.issuedAt) return halt("policy_not_yet_valid", "signed policy is not yet valid");
    if (now > this.#policy.doc.expiresAt) return halt("policy_expired", "signed policy has expired; a human must sign a fresh policy");

    const reg = this.#policy.toolsByName.get(proposal.tool);
    if (!reg) return halt("unknown_tool", `tool "${proposal.tool}" is not in the signed tool registry; unknown halts (Tier 4)`);
    const effects = [...reg.effects];
    if (reg.action !== proposal.action)
      return halt("tool_action_mismatch", `tool ${proposal.tool} is registered for action ${reg.action}, not ${proposal.action}`, effects);
    const rule = this.#policy.rulesByAction.get(proposal.action);
    if (!rule) return halt("unknown_action", `no policy rule for action "${proposal.action}"`, effects);
    if (!effects.includes(proposal.effect))
      return halt("effect_not_in_registry",
        `claimed effect ${proposal.effect} is not a registered effect of tool ${proposal.tool} (${effects.join("+")}); classification disputed`, effects);
    for (const k of Object.keys(proposal.args)) {
      if (!reg.allowedArgs.includes(k))
        return halt("unknown_arg", `arg "${k}" is not in the registered arg schema for tool ${proposal.tool}`, effects);
      const v = proposal.args[k];
      if (v !== null && typeof v === "object")
        return halt("malformed_args", `arg "${k}" is a nested object/array; args are scalar-only (nested decoys halt)`, effects);
    }
    // Args economics cross-check: decoy amount/recipient in args refuse.
    if (reg.amountArg && proposal.args[reg.amountArg] !== undefined &&
        proposal.args[reg.amountArg] !== proposal.amount)
      return halt("args_amount_mismatch", `args.${reg.amountArg} does not equal proposal amount`, effects);
    if (reg.recipientArg && proposal.args[reg.recipientArg] !== undefined &&
        proposal.args[reg.recipientArg] !== proposal.recipient)
      return halt("args_recipient_mismatch", `args.${reg.recipientArg} does not equal proposal recipient`, effects);
    if (reg.mintArg && proposal.args[reg.mintArg] !== undefined &&
        proposal.args[reg.mintArg] !== proposal.mint)
      return halt("args_mint_mismatch", `args.${reg.mintArg} does not equal proposal mint`, effects);

    const { recipientApplicable, amountApplicable, mintApplicable } =
      applicability(effects, proposal, rule);
    const prelim = preliminaryTier(this.#policy, effects, amount ?? undefined, proposal.action);
    const refuse = (tier: RiskTier, code: string, reason: string, capHash?: string) =>
      this.finish(state, proposal, presented, now, "refuse", tier, code, reason,
        { effectiveEffects: effects, capabilityHash: capHash });

    const forbid = matchForbid(this.#policy, { action: proposal.action, tool: proposal.tool,
      recipient: proposal.recipient, effects, amount: amount ?? undefined, recipientApplicable, amountApplicable });
    if (forbid) return refuse(prelim, "forbidden",
      "forbidden by signed policy (forbid rule id/text withheld from receipts)");
    if (state.paused || this.#policy.doc.paused === true)
      return refuse(prelim, "paused", "paused (signed policy or runtime); every action is blocked");

    if (effects.includes("money")) {
      if (amount === undefined) return halt("missing_amount", "money action proposed without an amount", effects);
      if (proposal.recipient === undefined) return halt("missing_recipient", "money action proposed without a recipient", effects);
      if (proposal.mint === undefined) return halt("missing_mint", "money action proposed without a mint", effects);
    }
    if (effects.some((e) => ["external_send","irreversible_person","data_release","permission_change"].includes(e)) &&
        proposal.recipient === undefined)
      return halt("missing_recipient", `${effects.join("+")} action proposed without a recipient`, effects);
    if (effects.length === 1 && effects[0] === "read" && amount !== undefined && amount !== 0n)
      return halt("effect_amount_mismatch", "read action carries a non-zero amount; classification disputed", effects);

    if (rule.maxAmount !== undefined) {
      if (amount === undefined) return halt("missing_amount", `action "${proposal.action}" is amount-bounded but no amount was proposed`, effects);
      if (amount > parseAmount(rule.maxAmount)!)
        return refuse(Math.max(prelim, 2) as RiskTier, "over_policy_cap",
          "amount exceeds the signed policy per-action cap (limit withheld from receipts)");
    }
    if (rule.allowedRecipients !== undefined) {
      if (proposal.recipient === undefined) return halt("missing_recipient", `action "${proposal.action}" is recipient-bounded but no recipient was proposed`, effects);
      if (!rule.allowedRecipients.includes(proposal.recipient))
        return refuse(Math.max(prelim, 2) as RiskTier, "recipient_not_allowed", "recipient is not on the policy allowlist (recipient itself is hash-only in the receipt)");
    }
    if (rule.allowedTools !== undefined && !rule.allowedTools.includes(proposal.tool))
      return refuse(Math.max(prelim, 2) as RiskTier, "tool_not_allowed", `tool ${proposal.tool} is not on the policy allowlist for "${proposal.action}"`);
    if (rule.allowedMints !== undefined) {
      if (proposal.mint === undefined) return halt("missing_mint", `action "${proposal.action}" is mint-bounded but no mint was proposed`, effects);
      if (!rule.allowedMints.includes(proposal.mint))
        return refuse(Math.max(prelim, 2) as RiskTier, "mint_not_allowed", "mint is not on the policy allowlist (mint itself is hash-only in the receipt)");
    }
    if (rule.periodLimit !== undefined && amount !== undefined && amount > 0n &&
        windowSum(state.spendEvents, proposal.action, rule.periodSeconds!, now) + amount > parseAmount(rule.periodLimit)!)
      return refuse(Math.max(prelim, 2) as RiskTier, "over_period_cap",
        "amount would exceed the signed policy sliding period limit (limit withheld from receipts)");
    if (this.#policy.doc.globalPeriodLimit !== undefined && amount !== undefined && amount > 0n &&
        windowSum(state.spendEvents, null, this.#policy.doc.globalPeriodSeconds!, now) + amount > parseAmount(this.#policy.doc.globalPeriodLimit)!)
      return refuse(Math.max(prelim, 2) as RiskTier, "over_global_cap",
        "amount would exceed the signed policy sliding global period limit (limit withheld from receipts)");
    const callCap = callCapFor(rule, amount ?? undefined);
    if (callCap &&
        windowCount(state.spendEvents, proposal.action, callCap.seconds, now) + 1 > callCap.limit)
      return refuse(Math.max(prelim, 2) as RiskTier, "over_call_cap",
        callCap.isDefault
          ? "call rate would exceed the default call cap (limit withheld from receipts)"
          : "call count would exceed the signed policy call cap (limit withheld from receipts)");

    /* Presenter binding + capability chain. */
    const agent = this.#policy.agentsById.get(proposal.agentId);
    if (!agent || agent.revoked)
      return refuse(prelim, "agent_unknown", `agentId ${proposal.agentId} is not a registered non-revoked agent`);
    if (this.#sessionExclusive && proposal.agentId !== this.#sessionAgentId)
      return refuse(prelim, "session_agent_mismatch",
        "session-exclusive gate only evaluates proposals for its session agent");
    let capability: CapabilityDoc | undefined;
    let capabilityHash: string | undefined;
    let covers = false;
    if (presented.capabilityChain !== undefined) {
      const checked = verifyCapabilityChain(presented.capabilityChain, this.#policy, now, new Set(state.revokedCaps));
      if (!checked.ok) return refuse(prelim, "capability_refused",
        "capability chain refused (chain detail withheld from receipts)");
      capability = checked.leaf; capabilityHash = checked.chainHash;
      if (capability!.holder !== proposal.agentId)
        return refuse(prelim, "presenter_not_leaf_holder",
          "leaf capability holder is not the presenting agent; bearer/truncated chains refuse", capabilityHash);
      covers = capabilityCovers(capability!, { action: proposal.action, tool: proposal.tool, effects,
        recipient: proposal.recipient, mint: proposal.mint, amount: amount ?? undefined,
        recipientApplicable, mintApplicable, amountApplicable });
    }
    // Proof-of-possession: presented proof, or session-key mode minting.
    let proof = presented.presenterProof;
    if (!proof && this.#sessionKey && !this.#sessionKeyProblem &&
        this.#sessionAgentId === proposal.agentId) {
      proof = presenterProofFor(this.#sessionKey, { proposal,
        capabilityChain: presented.capabilityChain ?? null, policy: this.#policy,
        nonce: `session:${proposal.callId}:${actionHashOf(proposal).slice(0, 16)}`,
        issuedAt: now, expiresAt: now + Math.min(300_000, this.#policy.doc.approvalMaxAgeMs) });
      presented = { ...presented, presenterProof: proof };
    }
    if (!proof)
      return refuse(prelim, "presenter_proof_required",
        "presenter proof-of-possession by the registered agent / leaf holder is required; bearer presentation refuses", capabilityHash);
    const proofProblem = this.checkPresenterProof(proof, proposal, capabilityHash, now);
    if (proofProblem) return refuse(prelim, "presenter_proof_refused", proofProblem, capabilityHash);
    const presenterNonceKey = `${proposal.agentId}:${proof.doc.nonce}`;
    const callKey = `${proposal.agentId}:${proposal.callId}`;
    // Replay checks fire at the commit point (after cert/token validation)
    // so the most specific refusal reason surfaces first.
    const replayProblem = (): { code: string; reason: string } | null =>
      state.presenterNonces.includes(presenterNonceKey)
        ? { code: "presenter_proof_replay", reason: "presenter proof nonce already spent" }
        : state.calls.includes(callKey)
          ? { code: "call_replay", reason: "callId already allowed for this agent; duplicate call refuses" }
          : null;

    const tier = deriveTier({ policy: this.#policy, effects, action: proposal.action,
      irreversibleOnPerson: proposal.irreversibleOnPerson, reg,
      amount: amount ?? undefined, capabilityTierCeiling: capability?.tierCeiling,
      capabilityPresent: capability !== undefined, covers });
    const evidence = presented.evidence ?? [];

    /* Evidence checked at every tier when presented. */
    for (const ev of evidence) {
      const v = checkEvidence(ev, this.#policy, Math.min(tier, 3) as 0 | 1 | 2 | 3, now,
        { runtimeRevokedApprovers: state.revokedApprovers });
      if (v.status === "malformed") return halt("evidence_malformed",
        "evidence malformed (detail withheld from receipts)", effects);
      if (v.status === "disputed") return halt("evidence_disputed",
        "disputed evidence halts (Tier 4; detail withheld from receipts)", effects);
      if (v.status === "unsigned")
        return refuse(tier, "evidence_unsigned",
          `unsigned evidence cannot drive Tier ${tier} (detail withheld from receipts)`, capabilityHash);
      if (v.status === "stale")
        return refuse(tier, "evidence_stale",
          `stale evidence cannot drive Tier ${tier} (detail withheld from receipts)`, capabilityHash);
    }
    if (tier >= 2) {
      const required = tier === 3 ? this.#policy.doc.evidence.requiredTier3 : this.#policy.doc.evidence.requiredTier2;
      const byKind = new Map<string, string>();
      for (const e of evidence) if (!byKind.has(e.kind)) byKind.set(e.kind, e.hash);
      const usedHashes = new Set<string>(); const missing: string[] = [];
      for (const k of required) {
        const h = evidence.find((e) => e.kind === k && !usedHashes.has(e.hash))?.hash;
        if (!h) missing.push(k); else usedHashes.add(h);
      }
      if (missing.length > 0)
        return this.finish(state, proposal, presented, now, "escalate", tier, "evidence_required",
          `Tier ${tier} requires fresh signed ${missing.join(", ")} evidence (distinct commitments) before approval can allow`,
          { effectiveEffects: effects, capabilityHash });
    }

    const allowanceHash = this.allowanceHash(state, proposal.action, now);
    // K2: one burn plan (decision.ts) drives gate commit and log tracking.
    const spendEvent: SpendEvent = { action: proposal.action,
      amount: (amount ?? 0n).toString(), at: now, callKey };
    const commitAllow = (extra: { nonceKey?: string; certNonceKey?: string }) => () => {
      const plan = burnPlanForAllow({ tier,
        certificatePresented: presented.certificate !== undefined,
        approvalTokenPresented: presented.approvalToken !== undefined });
      if (plan.burnApprovalNonce && extra.nonceKey) {
        state.nonces.push(extra.nonceKey); state.burnedAt[`approval:${extra.nonceKey}`] = now;
      }
      if (plan.burnCertificateNonce && extra.certNonceKey) {
        state.certNonces.push(extra.certNonceKey); state.burnedAt[`cert:${extra.certNonceKey}`] = now;
      }
      if (plan.burnPresenterNonce) {
        state.presenterNonces.push(presenterNonceKey);
        state.burnedAt[`presenter:${presenterNonceKey}`] = now;
      }
      if (plan.burnCall) { state.calls.push(callKey); state.burnedAt[`call:${callKey}`] = now; }
      state.spendEvents.push(spendEvent);
    };
    const burnHashesFor = (extra: { nonceKey?: string; certNonceKey?: string }) => {
      const plan = burnPlanForAllow({ tier,
        certificatePresented: presented.certificate !== undefined,
        approvalTokenPresented: presented.approvalToken !== undefined });
      return {
        ...(plan.burnApprovalNonce && extra.nonceKey
          ? { approvalNonceHash: burnHashOf("approval", extra.nonceKey, this.#salt) } : {}),
        ...(plan.burnCertificateNonce && extra.certNonceKey
          ? { certNonceHash: burnHashOf("cert", extra.certNonceKey, this.#salt) } : {}),
        presenterNonceHash: burnHashOf("presenter", presenterNonceKey, this.#salt),
        callHash: burnHashOf("call", callKey, this.#salt),
        spendCommitment: spendCommitmentOf(spendEvent, this.#salt),
      };
    };

    if (tier <= 1) {
      // A presented certificate/token at low tier is validated, never ignored.
      // K2 burn rule: certificate nonce burns at any tier; approval token
      // nonce does NOT burn at Tier <= 1 (validated only, receipt carries
      // no approver/nonce). Log verifier tracks the identical plan.
      let certNonceKey: string | undefined;
      if (presented.certificate) {
        const p = this.checkCertificate(state, presented.certificate, proposal, capabilityHash, evidence, allowanceHash, now, tier);
        if (p) return refuse(tier, "certificate_mismatch", p, capabilityHash);
        certNonceKey = `${proposal.agentId}:${presented.certificate.nonce}`;
        if (state.certNonces.includes(certNonceKey))
          return refuse(tier, "certificate_replay", "certificate nonce already spent; single-use certificate replay refused at any tier", capabilityHash);
      }
      if (presented.approvalToken) {
        const p = this.checkTokenShape(state, presented.approvalToken, proposal, effects, capabilityHash, evidence, now, capability?.tierCeiling);
        if (p) return refuse(tier, p.code, p.reason, capabilityHash);
      }
      const rp = replayProblem();
      if (rp) return refuse(tier, rp.code, rp.reason, capabilityHash);
      return this.finish(state, proposal, presented, now, "allow", tier,
        tier === 0 ? "allow_read" : "allow_bounded",
        tier === 0 ? "read inside signed policy, capability, and presenter proof"
          : "bounded action inside signed policy, attenuated capability, and presenter proof",
        { effectiveEffects: effects, capabilityHash, burnHashes: burnHashesFor({ certNonceKey }),
          commit: commitAllow({ certNonceKey }) });
    }

    const cert = presented.certificate;
    if (!cert)
      return this.finish(state, proposal, presented, now, "escalate", tier, "certificate_required",
        tier === 3 ? "irreversible/person-affecting action: certificate and named human bound approval required (Tier 3 routing; no real-world person-protection claim)"
          : "Tier 2 action: certificate and named human approval required",
        { effectiveEffects: effects, capabilityHash });
    const certProblem = this.checkCertificate(state, cert, proposal, capabilityHash, evidence, allowanceHash, now, tier);
    if (certProblem) return refuse(tier, "certificate_mismatch", certProblem, capabilityHash);
    const certNonceKey = `${proposal.agentId}:${cert.nonce}`;
    if (state.certNonces.includes(certNonceKey))
      return refuse(tier, "certificate_replay", "certificate nonce already spent; single-use certificate replay refused", capabilityHash);

    const token = presented.approvalToken;
    if (!token)
      return this.finish(state, proposal, presented, now, "escalate", tier, "approval_required",
        tier === 3 ? "irreversible/person-affecting action: fresh single-use named human approval required (Tier 3 routing)"
          : "above ask-first bound or outside capability: named human approval required",
        { effectiveEffects: effects, capabilityHash });
    const tokenProblem = this.checkTokenShape(state, token, proposal, effects, capabilityHash, evidence, now, capability?.tierCeiling);
    if (tokenProblem) return refuse(tier, tokenProblem.code, tokenProblem.reason, capabilityHash);
    const doc = token.doc;
    if (doc.tier !== tier)
      return refuse(tier, "approval_tier", `approval is for Tier ${doc.tier}, action requires Tier ${tier} (exact binding)`, capabilityHash);
    for (const ev of evidence)
      if (doc.issuedAt < ev.issuedAt)
        return refuse(tier, "approval_predates_evidence", "approval predates the evidence it binds; causal order refused", capabilityHash);
    const nonceKey = `${doc.approver}:${doc.nonce}`;
    if (this.#policy.doc.revokedNonces.includes(nonceKey))
      return refuse(tier, "approval_nonce_revoked", "approval nonce is revoked in policy", capabilityHash);
    if (state.nonces.includes(nonceKey))
      return refuse(tier, "approval_replay", "approval nonce already spent; single-use replay refused", capabilityHash);
    const rp = replayProblem();
    if (rp) return refuse(tier, rp.code, rp.reason, capabilityHash);

    return this.finish(state, proposal, presented, now, "allow", tier, "allow_approved",
      `approved by named human ${doc.approver}, bound to exact agent, call, action hash, recipient, effect, and expiry`,
      { effectiveEffects: effects, approver: doc.approver, nonce: doc.nonce, capabilityHash,
        burnHashes: burnHashesFor({ nonceKey, certNonceKey }),
        approvalRenderingHash: doc.renderingHash,
        commit: commitAllow({ nonceKey, certNonceKey }) });
  }

  private checkPresenterProof(proof: Signed<PresenterProofDoc>, proposal: Proposal,
    capabilityHash: string | undefined, now: number): string | null {
    const envProblem = signedEnvelopeProblem(proof, DOMAINS.presenter, "presenter proof");
    if (envProblem) return envProblem;
    const doc = proof.doc;
    const strict = strictKeys(doc, PRESENTER_KEYS, "presenter proof doc");
    if (strict) return strict;
    const agent = this.#policy.agentsById.get(proposal.agentId);
    if (!agent) return "presenter agent is not registered";
    if (doc.v !== 1) return "presenter proof version must be 1";
    if (proof.signer !== proposal.agentId) return "presenter proof signer label does not match agent";
    if (doc.holder !== proposal.agentId || doc.agentId !== proposal.agentId)
      return "presenter proof holder/agent does not match the proposing agent";
    if (doc.holderPublicKeyHex !== agent.publicKeyHex || proof.publicKeyHex !== agent.publicKeyHex)
      return "presenter proof key is not the registered agent session key";
    if (doc.callId !== proposal.callId) return "presenter proof callId mismatch";
    if (doc.actionHash !== actionHashOf(proposal)) return "presenter proof action hash mismatch; changed payloads refuse";
    if (doc.capabilityChainHash !== (capabilityHash ?? null)) return "presenter proof capability chain mismatch";
    if (doc.policyHash !== this.#policy.policyHash)
      return "presenter proof is not bound to this policy hash (cross-policy proof refused)";
    if (!isCleanString(doc.nonce)) return "presenter proof nonce missing";
    if (!Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) || !(doc.expiresAt > doc.issuedAt))
      return "presenter proof window malformed";
    if (doc.issuedAt > now) return "presenter proof is future-dated";
    if (now > doc.expiresAt) return "presenter proof has expired";
    if (doc.expiresAt - doc.issuedAt > this.#policy.doc.approvalMaxAgeMs) return "presenter proof window too long";
    if (!verifyDoc(agent.publicKeyHex, DOMAINS.presenter, doc, proof.signatureHex))
      return "presenter proof signature does not verify for the leaf holder / agent session key";
    return null;
  }

  private checkCertificate(state: PolicyState, cert: ActionCertificate, proposal: Proposal,
    capabilityHash: string | undefined, evidence: EvidenceCommitment[],
    allowanceHash: string, now: number, tier: RiskTier): string | null {
    void state;
    const strict = strictKeys(cert, CERT_KEYS, "certificate");
    if (strict) return strict;
    if (cert.v !== 2) return "certificate version must be 2";
    if (cert.agentId !== proposal.agentId || cert.callId !== proposal.callId)
      return "certificate agent/call does not match the exact proposal";
    if (!isHex64(cert.actionHash) || cert.actionHash !== actionHashOf(proposal))
      return "certificate action hash does not match the exact action; changed payloads refuse";
    if (cert.policyHash !== this.#policy.policyHash) return "certificate policy hash does not match the signed policy";
    if (cert.capabilityChainHash !== (capabilityHash ?? null))
      return "certificate capability chain hash does not match the presented chain";
    if (cert.evidenceHash !== evidenceHashOf(evidence)) return "certificate evidence hash does not match presented evidence";
    if (cert.allowanceHash !== allowanceHash) return "certificate allowance commitment is stale; allowance state moved";
    if (tier >= 2 && cert.tier !== tier) return `certificate is for Tier ${cert.tier}, action requires Tier ${tier}`;
    if (!isCleanString(cert.nonce)) return "certificate has no nonce";
    if (!Number.isSafeInteger(cert.expiresAt) || now > cert.expiresAt) return "certificate has expired";
    if (cert.expiresAt - now > this.#policy.doc.approvalMaxAgeMs)
      return "certificate expiry is too far out (bounded by approvalMaxAgeMs)";
    return null;
  }

  private checkTokenShape(state: PolicyState, token: Signed<ApprovalTokenDoc>, proposal: Proposal, effects: EffectClass[],
    capabilityHash: string | undefined, evidence: EvidenceCommitment[], now: number,
    capabilityTierCeiling?: number):
    { code: string; reason: string } | null {
    const envProblem = signedEnvelopeProblem(token, DOMAINS.approval, "approval token");
    if (envProblem) return { code: "approval_malformed", reason: envProblem };
    const doc = token.doc;
    const strict = strictKeys(doc, TOKEN_KEYS, "approval token doc");
    if (strict) return { code: "approval_malformed", reason: strict };
    if (doc.v !== 4) return { code: "approval_malformed", reason: "approval token version must be 4 (WYSIWYS rendering bound)" };
    const approver = this.#policy.approversByName.get(doc.approver);
    if (!approver) return { code: "approver_unknown", reason: `approver "${doc.approver}" is not a named approver in the signed policy` };
    if (approver.revoked || state.revokedApprovers.includes(doc.approver))
      return { code: "approver_revoked", reason: `approver "${doc.approver}" is revoked` };
    if (token.signer !== doc.approver) return { code: "approval_signature", reason: "approval signer label does not match named approver" };
    if (token.publicKeyHex !== approver.publicKeyHex ||
        !verifyDoc(approver.publicKeyHex, DOMAINS.approval, doc, token.signatureHex))
      return { code: "approval_signature", reason: "approval signature does not verify for the named approver" };
    if (doc.agentId !== proposal.agentId || doc.callId !== proposal.callId)
      return { code: "approval_agent_call", reason: "approval is bound to a different agentId/callId" };
    if (doc.actionHash !== actionHashOf(proposal))
      return { code: "approval_payload", reason: "approval bound to a different action hash; changed payloads refuse" };
    if (doc.policyHash !== this.#policy.policyHash)
      return { code: "approval_policy", reason: "approval issued under a different policy" };
    if (doc.action !== proposal.action || doc.tool !== proposal.tool || doc.effect !== proposal.effect ||
        hashJson(doc.effectiveEffects) !== hashJson(effects))
      return { code: "approval_effect", reason: "approval action/tool/effect does not match the exact action" };
    if (doc.recipient !== (proposal.recipient ?? null))
      return { code: "approval_recipient", reason: "approval recipient does not match the exact recipient" };
    if (doc.amount !== (proposal.amount ?? null))
      return { code: "approval_amount", reason: "approval amount does not match the exact amount" };
    if (doc.mint !== (proposal.mint ?? null))
      return { code: "approval_mint", reason: "approval mint does not match the exact mint" };
    if (doc.capabilityChainHash !== (capabilityHash ?? null))
      return { code: "approval_capability", reason: "approval capability chain does not match the presented chain" };
    if (doc.evidenceHash !== evidenceHashOf(evidence))
      return { code: "approval_evidence", reason: "approval evidence set does not match presented evidence; swapped evidence refuses" };
    if (doc.modelOutputHash !== (proposal.modelReceipt?.outputHash ?? null))
      return { code: "approval_model", reason: "approval model output hash does not match the proposal model receipt" };
    if (!isCleanString(doc.nonce)) return { code: "approval_nonce_missing", reason: "approval has no nonce" };
    if (!Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) || !(doc.expiresAt > doc.issuedAt))
      return { code: "approval_window", reason: "approval validity window malformed" };
    if (doc.issuedAt > now) return { code: "approval_future", reason: "approval is future-dated" };
    if (now > doc.expiresAt) return { code: "approval_expired", reason: "approval has expired" };
    if (now - doc.issuedAt > this.#policy.doc.approvalMaxAgeMs)
      return { code: "approval_stale", reason: "approval is not fresh within the policy approval window" };
    if (doc.expiresAt - doc.issuedAt > this.#policy.doc.approvalMaxAgeMs)
      return { code: "approval_window_too_long", reason: "approval validity window exceeds policy freshness bound" };
    if (doc.tier !== 2 && doc.tier !== 3)
      return { code: "approval_tier", reason: "approval tier must be 2 or 3" };
    const expectedRendering = approvalRenderingFor({ proposal, effectiveEffects: effects,
      tier: doc.tier, expiresAt: doc.expiresAt, approver: doc.approver,
      policy: this.#policy, evidence,
      capabilityChainHash: capabilityHash ?? null, capabilityTierCeiling });
    if (doc.rendering !== expectedRendering || doc.renderingHash !== hashJson({ rendering: expectedRendering }))
      return { code: "approval_rendering", reason: "approval rendering (what the human was shown) does not match the exact recipient/amount/effect/expiry/args; WYSIWYS mismatch refuses" };
    return null;
  }
}

/* Neuron receipt adapters. Effect/action still derived+checked by the gate
 * against the signed registry; adapters only shape the proposal. */
export function proposalFromPaymentReceipt(receipt: PaymentReceipt, action: string,
  args: Record<string, unknown>, modelReceipt?: ModelCallReceipt): Proposal {
  return { agentId: receipt.agentId, callId: receipt.callId, tool: receipt.tool, action,
    effect: "money", args, amount: receipt.amount, mint: receipt.mint,
    recipient: receipt.destination, ...(modelReceipt ? { modelReceipt } : {}) };
}
export function proposalFromToolReceipt(receipt: ToolCallReceipt, action: string,
  effect: EffectClass, args: Record<string, unknown>,
  opts: { irreversibleOnPerson?: boolean; modelReceipt?: ModelCallReceipt } = {}): Proposal {
  return { agentId: receipt.agentId, callId: receipt.callId, tool: receipt.tool, action, effect, args,
    ...(receipt.payment ? { amount: receipt.payment.amount, mint: receipt.payment.mint,
      recipient: receipt.payment.destination } : {}),
    ...(opts.irreversibleOnPerson !== undefined ? { irreversibleOnPerson: opts.irreversibleOnPerson } : {}),
    ...(opts.modelReceipt ? { modelReceipt: opts.modelReceipt } : {}) };
}
