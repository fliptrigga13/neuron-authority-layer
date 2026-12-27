import { canonicalJson, errorText, hashJson, isHex64, parseAmount, plainArrayValues, PLAIN_ARRAY_INTAKE_MAX, PLAIN_ARRAY_LOG_MAX, snapshotFreeze, strictKeys } from "./canonical.ts";
import { DOMAINS, signedEnvelopeProblem, verifyDoc, type Signed } from "./keys.ts";
import { APPROVAL_RECEIPT_KEYS, PLAINTEXT_AUDIT_WARNING, makeHeadPin, receiptLeaf, receiptSignatureValid,
  type ApprovalReceipt, type AuditPayload, type HeadPin } from "./neuron.ts";
import { compilePolicy, matchForbid, type CompiledPolicy, type PolicyDoc } from "./policy.ts";
import { capabilityCovers, verifyCapabilityChain, type CapabilityDoc } from "./capability.ts";
import { checkEvidence, evidenceHashOf, type EvidenceCommitment } from "./evidence.ts";
import { actionHashOf, approvalRenderingFor, ApprovalGate, burnHashOf, CLOCK_FLOOR_WARNING_ACK, presentationHashOf,
  saltedCommitmentOf, spendCommitmentOf, stateHashOf, stateHashOfCommitments, type ActionCertificate,
  type AdminDoc, type ApprovalTokenDoc, type GateResult, type PresenterProofDoc,
  type Proposal } from "./gate.ts";
import { InMemoryAuthorityStore, emptyPolicyState, type PolicyState, type SpendEvent } from "./store.ts";
import { applicability, burnPlanForAllow, callCapFor, deriveTier, windowCount, windowSum } from "./decision.ts";

/** Offline verifier. Trust roots are pinned by the verifier caller, never
 * carried by the bundle/log: trusted issuers, policy hash, checker public
 * key, and head pin are required inputs. Missing pin = not ok. Pin
 * distribution itself is assumed, not proven: whoever supplies pins
 * defines truth.
 *
 * Hash-only log (default): receipts carry commitments only. This verifies
 * checker signatures, hash chain + head pin, state-commitment continuity
 * (stateHash), burn/replay commitments, pruning/clock-recovery signals,
 * and metadata consistency. It does NOT recheck caps, allowlists,
 * forbids, token/capability/evidence bindings, or tier derivation: that
 * second line requires disclosed payloads (pins.disclosedPayloads, one
 * audit payload per receipt, hash-checked against the receipt) or bundle
 * replay. Shared decision core note: gate and verifier share decision.ts,
 * so disclosed verification is a consistency check, not an independent
 * implementation; a bug there is common-mode.
 *
 * Hostile inputs never throw: getter pins, malformed initialState, and
 * malformed bundles return not-ok (L6). */
export interface InitialTrackedState {
  nonces?: string[]; certNonces?: string[]; calls?: string[];
  presenterNonces?: string[]; spendEvents?: SpendEvent[]; highWaterMs?: number;
  /** Chain position before the first receipt (checkpoint suffix logs). */
  prevReceiptHash?: string;
  /** Commitment salt disclosed with the initial-state pin (audit
   * material). Required to hash initial plaintext into the salted
   * commitments the receipts carry. */
  commitmentSalt?: string;
}
export interface LogPins { pin?: HeadPin; pinnedCheckerPublicKeyHex?: string;
  pinnedPolicyHash?: string; initialState?: InitialTrackedState;
  /** Explicitly disclosed plaintext audit payloads aligned by index;
   * null = hash-only for that receipt. Sensitive: handle as audit data. */
  disclosedPayloads?: (AuditPayload | null)[];
  /** Commitment salt pin (audit disclosure). Alternatively carried by
   * initialState.commitmentSalt or each disclosed payload. Hash-only
   * verification with empty initial state needs no salt: commitments
   * are tracked opaquely. */
  commitmentSalt?: string;
  /** Default false: unsigned-test receipts are rejected. */
  allowUnsignedTestReceipts?: boolean; }
export interface LogCheck { ok: boolean; problems: string[]; headHash: string;
  counts: Record<string, number>; pinChecked: boolean; }

const GENESIS = "0".repeat(64);
function snapshotPlainObject(v: unknown, label: string, problems: string[]): Record<string, unknown> | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) { problems.push(`${label} malformed (not an object)`); return null; }
  const out: Record<string, unknown> = {};
  try {
    for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(v))) {
      if (d.get || d.set) { problems.push(`${label}.${k} is an accessor; pins must be plain values`); return null; }
      if (d.value !== undefined) out[k] = d.value;
    }
  } catch (e) { problems.push(`${label} malformed: ${errorText(e)}`); return null; }
  return out;
}
/** Values or null, computed once (v0.7.6: pruned-list checks called
 * isStringList twice per receipt, re-walking descriptors each time). */
const stringListValues = (v: unknown): string[] | null => {
  try {
    const vals = plainArrayValues(v, "string list", PLAIN_ARRAY_LOG_MAX);
    return vals.every((x) => typeof x === "string") ? vals as string[] : null;
  } catch { return null; }
};
const isStringList = (v: unknown): v is string[] => stringListValues(v) !== null;
function spendEventsProblem(v: unknown): string | null {
  let events: unknown[];
  try { events = plainArrayValues(v, "spendEvents", PLAIN_ARRAY_LOG_MAX); }
  catch { return "spendEvents must be a plain list"; }
  for (const e of events) {
    if (!e || typeof e !== "object" || Array.isArray(e)) return "spendEvent is not an object";
    const x = e as Record<string, unknown>;
    const strict = strictKeys(x, ["action","amount","at","callKey"], "spendEvent");
    if (strict) return strict;
    if (typeof x.action !== "string" || parseAmount(x.amount) === null ||
        !Number.isSafeInteger(x.at) || typeof x.callKey !== "string")
      return "spendEvent fields malformed";
  }
  return null;
}
function initialStateProblem(v: unknown): string | null {
  if (v === undefined) return null;
  if (!v || typeof v !== "object" || Array.isArray(v)) return "initialState must be an object";
  const strict = strictKeys(v, ["nonces","certNonces","calls","presenterNonces","spendEvents",
    "highWaterMs","prevReceiptHash","commitmentSalt"], "initialState");
  if (strict) return strict;
  const x = v as Record<string, unknown>;
  for (const f of ["nonces","certNonces","calls","presenterNonces"])
    if (x[f] !== undefined && !isStringList(x[f])) return `initialState.${f} must be a list of strings`;
  if (x.spendEvents !== undefined) { const p = spendEventsProblem(x.spendEvents); if (p) return `initialState.${p}`; }
  if (x.highWaterMs !== undefined && !Number.isSafeInteger(x.highWaterMs))
    return "initialState.highWaterMs must be a safe integer";
  if (x.prevReceiptHash !== undefined && !isHex64(x.prevReceiptHash))
    return "initialState.prevReceiptHash must be hex64";
  if (x.commitmentSalt !== undefined && !isHex64(x.commitmentSalt))
    return "initialState.commitmentSalt must be hex64";
  return null;
}

export function verifyApprovalLog(receiptsIn: unknown, policy: CompiledPolicy,
  pinsIn: LogPins | null = {}): LogCheck {
  const problems: string[] = []; const counts: Record<string, number> = Object.create(null);
  try {
    return verifyApprovalLogInner(receiptsIn, policy, pinsIn, problems, counts);
  } catch (e) {
    problems.push(`log verification failed closed: ${errorText(e)}`);
    return { ok: false, problems, headHash: GENESIS, counts, pinChecked: false };
  }
}

function verifyApprovalLogInner(receiptsIn: unknown, policy: CompiledPolicy,
  pinsIn: LogPins | null, problems: string[], counts: Record<string, number>): LogCheck {
  let policyOk = false;
  try {
    policyOk = !!policy && typeof policy === "object" &&
      !!(policy as CompiledPolicy).doc && typeof (policy as CompiledPolicy).policyHash === "string";
  } catch { policyOk = false; }
  if (!policyOk)
    return { ok: false, problems: ["compiled policy missing or malformed"], headHash: GENESIS,
      counts, pinChecked: false };
  const pinsObj = pinsIn === null ? null : snapshotPlainObject(pinsIn, "pins", problems);
  const pins = (pinsObj ?? {}) as LogPins;
  if (pinsObj) {
    const strict = strictKeys(pinsObj, ["pin","pinnedCheckerPublicKeyHex","pinnedPolicyHash",
      "initialState","disclosedPayloads","allowUnsignedTestReceipts","commitmentSalt"], "pins");
    if (strict) problems.push(strict);
  }
  let pin: HeadPin | undefined;
  if (pins.pin !== undefined) {
    const pinObj = snapshotPlainObject(pins.pin, "pins.pin", problems);
    if (pinObj) {
      const strict = strictKeys(pinObj, ["leafCount","headHash","merkleRoot","dataHash"], "pins.pin");
      if (strict) problems.push(strict);
      if (!Number.isSafeInteger(pinObj.leafCount) || (pinObj.leafCount as number) < 0 ||
          !isHex64(pinObj.headHash) || !isHex64(pinObj.merkleRoot) || !isHex64(pinObj.dataHash))
        problems.push("pins.pin fields malformed");
      else pin = pinObj as unknown as HeadPin;
    }
  }
  let receipts: ApprovalReceipt[] = [];
  try {
    if (!Array.isArray(receiptsIn)) problems.push("log is not a list");
    else receipts = plainArrayValues(receiptsIn, "log", PLAIN_ARRAY_LOG_MAX).map((r, idx) => {
      try { return snapshotFreeze(r) as ApprovalReceipt; }
      catch (e) { problems.push(`receipt ${idx} malformed: ${errorText(e)}`);
        return null as unknown as ApprovalReceipt; }
    });
  } catch (e) { problems.push(`log malformed: ${errorText(e)}`); }
  if (!pin) problems.push("head pin required: without an externally pinned head, truncation is undetectable and the log is unverified");
  if (!pins.pinnedCheckerPublicKeyHex || !isHex64(pins.pinnedCheckerPublicKeyHex))
    problems.push("pinned checker public key required: unsigned/self-signed receipts prove nothing");
  if (pins.pinnedPolicyHash !== undefined && !isHex64(pins.pinnedPolicyHash))
    problems.push("pinned policy hash malformed");
  else if (pins.pinnedPolicyHash && pins.pinnedPolicyHash !== policy.policyHash)
    problems.push("pinned policy hash does not match the compiled policy");
  if (pins.pinnedCheckerPublicKeyHex && isHex64(pins.pinnedCheckerPublicKeyHex) &&
      pins.pinnedCheckerPublicKeyHex !== policy.doc.checkerPublicKeyHex)
    problems.push("pinned checker key does not match the signed policy checker key");
  if (pins.allowUnsignedTestReceipts !== undefined && typeof pins.allowUnsignedTestReceipts !== "boolean")
    problems.push("allowUnsignedTestReceipts must be boolean");
  if (pins.commitmentSalt !== undefined && !isHex64(pins.commitmentSalt))
    problems.push("pins.commitmentSalt must be hex64");

  // Initial state: strict shape, never silently ignored (L6).
  let init: InitialTrackedState = {};
  if (pins.initialState !== undefined) {
    const snapProblems: string[] = [];
    const initObj = snapshotPlainObject(pins.initialState, "pins.initialState", snapProblems);
    problems.push(...snapProblems);
    if (initObj) {
      const p = initialStateProblem(initObj);
      if (p) problems.push(p);
      else {
        try { init = snapshotFreeze(initObj) as InitialTrackedState; }
        catch (e) { problems.push(`initialState malformed: ${errorText(e)}`); }
      }
    }
  }
  // Disclosed payloads: aligned, snapshot-frozen, hash-checked per receipt.
  let disclosed: (AuditPayload | null)[] | undefined;
  if (pins.disclosedPayloads !== undefined) {
    // plainArrayValues before any .length read: a proxy-array length trap
    // must degrade to a specific problem, not the outer catch that
    // resets head/counts/pinChecked (v0.7.5 reverse audit).
    let disclosedVals: unknown[] | null = null;
    try { disclosedVals = plainArrayValues(pins.disclosedPayloads, "disclosedPayloads", PLAIN_ARRAY_LOG_MAX); }
    catch (e) { problems.push(`disclosedPayloads malformed: ${errorText(e)}`); }
    if (disclosedVals !== null && disclosedVals.length !== receipts.length)
      problems.push("disclosedPayloads length does not match log length");
    else if (disclosedVals !== null) {
      try {
        disclosed = disclosedVals.map((d, idx) => {
          if (d === null) return null;
          try { return snapshotFreeze(d) as AuditPayload; }
          catch (e) { problems.push(`disclosed payload ${idx} malformed: ${errorText(e)}`); return null; }
        });
      } catch (e) {
        problems.push(`disclosedPayloads malformed: ${errorText(e)}`);
      }
    }
  }

  // Commitment salt resolution: pin, initial-state pin, and disclosed
  // payloads must agree when present. Required when initial plaintext
  // state or disclosed payloads must be hashed into salted commitments.
  const saltCandidates = new Set<string>();
  if (isHex64(pins.commitmentSalt)) saltCandidates.add(pins.commitmentSalt);
  if (isHex64(init.commitmentSalt)) saltCandidates.add(init.commitmentSalt);
  for (const d of disclosed ?? [])
    if (d?.commitmentSalt !== undefined) {
      if (isHex64(d.commitmentSalt)) saltCandidates.add(d.commitmentSalt);
      else problems.push("disclosed payload commitmentSalt must be hex64");
    }
  if (saltCandidates.size > 1)
    problems.push("commitment salt disagreement between pins/initialState/disclosed payloads");
  const salt = [...saltCandidates][0];
  const initialNonEmpty = (init.nonces?.length ?? 0) + (init.certNonces?.length ?? 0) +
    (init.calls?.length ?? 0) + (init.presenterNonces?.length ?? 0) +
    (init.spendEvents?.length ?? 0) > 0;
  if (!salt && (initialNonEmpty || (disclosed ?? []).some((d) => d !== null)))
    problems.push("commitment salt required to verify initial-state/disclosed commitments (disclosed only in an opted-in audit payload/bundle or salt pin); hash-only receipts alone do not reveal it");
  const effectiveSalt = salt ?? "";
  const tracked = {
    approvalNonceHashes: new Set((init.nonces ?? []).map((k) => burnHashOf("approval", k, effectiveSalt))),
    certNonceHashes: new Set((init.certNonces ?? []).map((k) => burnHashOf("cert", k, effectiveSalt))),
    callHashes: new Set((init.calls ?? []).map((k) => burnHashOf("call", k, effectiveSalt))),
    presenterNonceHashes: new Set((init.presenterNonces ?? []).map((k) => burnHashOf("presenter", k, effectiveSalt))),
    spendCommitments: (init.spendEvents ?? []).map((e) => spendCommitmentOf(e, effectiveSalt)),
    highWaterMs: init.highWaterMs ?? 0,
  };
  const disclosedSpendEvents: SpendEvent[] = [...(init.spendEvents ?? [])];
  const knownSpendByCommitment = new Map<string, SpendEvent>(
    disclosedSpendEvents.map((e) => [spendCommitmentOf(e, effectiveSalt), e]));
  const knownBurnExpiry = new Map<string, number>();
  const recoveryNonces = new Set<string>();
  let prev = init.prevReceiptHash ?? GENESIS;
  let prevTime = init.highWaterMs ?? -Infinity;
  const allowUnsigned = pins.allowUnsignedTestReceipts === true;

  receipts.forEach((r, i) => {
    try {
      if (!r || typeof r !== "object") { problems.push(`receipt ${i}: not an object`); return; }
      counts[r.verdict] = (counts[r.verdict] ?? 0) + 1;
      const strict = strictKeys(r, APPROVAL_RECEIPT_KEYS as unknown as string[], `receipt ${i}`);
      if (strict) problems.push(strict);
      if (r.kind !== "approval" || r.v !== 3) problems.push(`receipt ${i}: not a hash-only approval receipt v3`);
      if (r.receiptMark === "unsigned-halt") {
        problems.push(`receipt ${i}: unsigned-halt receipt is not evidence (uncommitted synthetic halt; never log-verifiable)`);
      } else if (r.receiptMark === "unsigned-test") {
        if (!allowUnsigned)
          problems.push(`receipt ${i}: unsigned-test receipt rejected by default (TEST_ONLY replay output is not evidence)`);
        else if (r.signatureHex !== "")
          problems.push(`receipt ${i}: unsigned-test receipt carries a signature`);
      } else if (r.receiptMark === "signed") {
        if (pins.pinnedCheckerPublicKeyHex && isHex64(pins.pinnedCheckerPublicKeyHex) &&
            !receiptSignatureValid(r, pins.pinnedCheckerPublicKeyHex))
          problems.push(`receipt ${i}: checker signature does not verify against the pinned checker key (tampered or fabricated)`);
      } else problems.push(`receipt ${i}: receiptMark missing/unknown`);
      if (r.prevReceiptHash !== prev) problems.push(`receipt ${i}: hash chain link broken (reorder, drop, or edit)`);
      if (r.policyHash !== policy.policyHash) problems.push(`receipt ${i}: policy hash does not match the signed policy`);
      for (const f of ["payloadHash","argsHash","presentationHash","stateHash","allowanceHash"] as const)
        if (!isHex64(r[f])) problems.push(`receipt ${i}: ${f} must be hex64`);
      if (!Array.isArray(r.evidenceHashes) || !r.evidenceHashes.every(isHex64))
        problems.push(`receipt ${i}: evidenceHashes must be a list of hex64`);
      if (!r.stateSnapshot || typeof r.stateSnapshot.paused !== "boolean" ||
          !isStringList(r.stateSnapshot.revokedCaps) || !isStringList(r.stateSnapshot.revokedApprovers))
        problems.push(`receipt ${i}: stateSnapshot malformed`);
      if (!Number.isSafeInteger(r.startedAt) || !Number.isSafeInteger(r.completedAt) || r.completedAt < r.startedAt)
        problems.push(`receipt ${i}: timestamps malformed`);
      // Clock recovery: the one permitted backwards step, issuer-signed.
      let recovered = false;
      if (r.clockRecovery !== undefined) {
        const env = r.clockRecovery;
        const envProblem = signedEnvelopeProblem(env, DOMAINS.admin, `receipt ${i} clockRecovery`);
        if (envProblem) problems.push(envProblem);
        else {
          const doc = env.doc;
          const docStrict = strictKeys(doc, ["v","action","target","policyHash","nonce","issuedAt","expiresAt","warningAck"],
            `receipt ${i} clockRecovery doc`);
          if (docStrict) problems.push(docStrict);
          else if (doc.v !== 1 || doc.action !== "clock_recovery" || doc.policyHash !== policy.policyHash ||
              env.publicKeyHex !== policy.issuerPublicKeyHex ||
              !verifyDoc(policy.issuerPublicKeyHex, DOMAINS.admin, doc, env.signatureHex) ||
              typeof doc.target !== "string" || !/^(0|[1-9][0-9]*)$/.test(doc.target) ||
              !Number.isSafeInteger(Number(doc.target)) ||
              !Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
              (doc.warningAck !== undefined && doc.warningAck !== CLOCK_FLOOR_WARNING_ACK) ||
              doc.expiresAt - doc.issuedAt > policy.doc.approvalMaxAgeMs)
            problems.push(`receipt ${i}: clockRecovery does not verify as an issuer clock_recovery doc for this policy`);
          else {
            const nonceKey = `${env.publicKeyHex}:${doc.nonce}`;
            if (recoveryNonces.has(nonceKey)) problems.push(`receipt ${i}: clockRecovery nonce reused`);
            recoveryNonces.add(nonceKey);
            tracked.highWaterMs = Number(doc.target);
            recovered = true;
          }
        }
      }
      if (Number.isSafeInteger(r.completedAt) && r.completedAt < prevTime && !recovered)
        problems.push(`receipt ${i}: timestamps go backwards without an issuer clock_recovery`);
      if (Number.isSafeInteger(r.completedAt)) prevTime = r.completedAt;
      if (r.verdict === "allow" && r.tier === 4) problems.push(`receipt ${i}: Tier 4 allow (unknown must halt)`);
      if (r.verdict === "halt_unknown" && r.tier !== 4) problems.push(`receipt ${i}: halt_unknown with tier ${r.tier}, expected 4`);
      // Pruning signals apply before the stateHash check.
      const prunedBurn = r.prunedBurnHashes === undefined ? [] : stringListValues(r.prunedBurnHashes);
      if (prunedBurn === null)
        problems.push(`receipt ${i}: prunedBurnHashes must be a list of hex64`);
      for (const h of prunedBurn ?? []) {
        if (!isHex64(h)) { problems.push(`receipt ${i}: prunedBurnHashes entry not hex64`); continue; }
        const expiry = knownBurnExpiry.get(h);
        if (expiry !== undefined && Number.isSafeInteger(r.completedAt) && r.completedAt <= expiry)
          problems.push(`receipt ${i}: burn commitment pruned before its document expired (unsafe pruning)`);
        tracked.approvalNonceHashes.delete(h); tracked.certNonceHashes.delete(h);
        tracked.presenterNonceHashes.delete(h);
        // Unknown hashes may be admin-nonce prunes (not tracked here).
      }
      const prunedSpend = r.prunedSpendCommitments === undefined ? []
        : stringListValues(r.prunedSpendCommitments);
      if (prunedSpend === null)
        problems.push(`receipt ${i}: prunedSpendCommitments must be a list of hex64`);
      // One filter rebuild, never indexOf+splice per prune (v0.7.6 RA:
      // oldest-first front-splice is O(prunes x tracked)).
      const pruneCounts = new Map<string, number>();
      for (const c of prunedSpend ?? []) {
        if (!isHex64(c)) { problems.push(`receipt ${i}: prunedSpendCommitments entry not hex64`); continue; }
        pruneCounts.set(c, (pruneCounts.get(c) ?? 0) + 1);
        const ev = knownSpendByCommitment.get(c);
        if (ev && Number.isSafeInteger(r.completedAt)) {
          let maxWindowSec = 3600;
          for (const rule of policy.doc.rules)
            if (rule.periodSeconds) maxWindowSec = Math.max(maxWindowSec, rule.periodSeconds);
          if (policy.doc.globalPeriodSeconds)
            maxWindowSec = Math.max(maxWindowSec, policy.doc.globalPeriodSeconds);
          if (ev.at > r.completedAt - maxWindowSec * 1000)
            problems.push(`receipt ${i}: spend commitment pruned inside its window (unsafe pruning)`);
        }
      }
      if (pruneCounts.size > 0) {
        const kept: string[] = [];
        for (const c of tracked.spendCommitments) {
          const n = pruneCounts.get(c) ?? 0;
          if (n > 0) { if (n === 1) pruneCounts.delete(c); else pruneCounts.set(c, n - 1); }
          else kept.push(c);
        }
        for (const n of pruneCounts.values())
          for (let k = 0; k < n; k++)
            problems.push(`receipt ${i}: pruned spend commitment was not tracked`);
        tracked.spendCommitments = kept;
      }
      const expectedStateHash = stateHashOfCommitments({
        approvalNonceHashes: [...tracked.approvalNonceHashes],
        certNonceHashes: [...tracked.certNonceHashes],
        callHashes: [...tracked.callHashes],
        presenterNonceHashes: [...tracked.presenterNonceHashes],
        spendCommitments: tracked.spendCommitments,
        highWaterMs: tracked.highWaterMs,
      });
      if (r.stateHash !== expectedStateHash)
        problems.push(`receipt ${i}: stateHash does not match tracked prior state commitments (nonce/call/spend history)`);
      if (r.verdict === "allow") {
        checkAllowHashOnly(r, i, policy, problems, tracked);
        const payload = disclosed?.[i];
        if (payload) checkAllowDisclosed(r, i, policy, problems, payload,
          { spendEvents: disclosedSpendEvents, knownSpendByCommitment, knownBurnExpiry,
            salt: effectiveSalt });
        // Track burns/spend from commitments (burn plan, decision.ts).
        const plan = burnPlanForAllow({ tier: r.tier,
          certificatePresented: r.certificateHash !== undefined,
          approvalTokenPresented: r.approvalNonceHash !== undefined });
        if (plan.burnApprovalNonce && r.approvalNonceHash) tracked.approvalNonceHashes.add(r.approvalNonceHash);
        if (plan.burnCertificateNonce && r.certNonceHash) tracked.certNonceHashes.add(r.certNonceHash);
        if (plan.burnPresenterNonce && r.presenterNonceHash) tracked.presenterNonceHashes.add(r.presenterNonceHash);
        if (plan.burnCall && r.callHash) tracked.callHashes.add(r.callHash);
        if (r.spendCommitment) tracked.spendCommitments.push(r.spendCommitment);
      } else {
        if (r.approvalNonceHash || r.certNonceHash || r.presenterNonceHash || r.callHash || r.spendCommitment)
          problems.push(`receipt ${i}: non-allow receipt carries burn/spend commitments`);
        const payload = disclosed?.[i];
        if (payload) checkPayloadHashes(r, i, problems, payload, effectiveSalt);
      }
      if (Number.isSafeInteger(r.completedAt))
        tracked.highWaterMs = Math.max(tracked.highWaterMs, r.completedAt);
      prev = receiptLeaf(r).toString("hex");
    } catch (e) {
      problems.push(`receipt ${i}: malformed (${errorText(e)})`);
      try { prev = receiptLeaf(r).toString("hex"); } catch { /* keep prev */ }
    }
  });
  if (pin) {
    try {
      const actual = makeHeadPin(receipts);
      if (actual.leafCount !== pin.leafCount)
        problems.push(`pin leafCount ${pin.leafCount} != log ${actual.leafCount} (truncation or extension)`);
      if (actual.headHash !== pin.headHash) problems.push("pin headHash mismatch (tail changed or truncated)");
      if (actual.merkleRoot !== pin.merkleRoot) problems.push("pin merkleRoot mismatch (tamper, drop, or reorder)");
      if (actual.dataHash !== pin.dataHash) problems.push("pin dataHash mismatch (receipt bytes changed)");
    } catch (e) { problems.push(`pin check failed: ${errorText(e)}`); }
  }
  return { ok: problems.length === 0, problems, headHash: prev, counts, pinChecked: pin !== undefined };
}

function checkAllowHashOnly(r: ApprovalReceipt, i: number, policy: CompiledPolicy,
  problems: string[], tracked: { approvalNonceHashes: Set<string>; certNonceHashes: Set<string>;
    callHashes: Set<string>; presenterNonceHashes: Set<string> }): void {
  if (r.stateSnapshot?.paused || policy.doc.paused) problems.push(`receipt ${i}: allow while paused`);
  const reg = policy.toolsByName.get(r.tool);
  if (!reg) problems.push(`receipt ${i}: tool not in signed registry`);
  else {
    if (reg.action !== r.action) problems.push(`receipt ${i}: tool/action registry mismatch`);
    let effectsMatch = false;
    try { effectsMatch = canonicalJson(r.effectiveEffects) === canonicalJson(reg.effects); }
    catch { effectsMatch = false; }
    if (!effectsMatch)
      problems.push(`receipt ${i}: effectiveEffects do not match signed registry`);
    if (!reg.effects.includes(r.effect as never))
      problems.push(`receipt ${i}: claimed effect not in signed registry effects`);
  }
  for (const [field, set, label] of [
    ["presenterNonceHash", tracked.presenterNonceHashes, "presenter nonce"],
    ["callHash", tracked.callHashes, "callId"],
  ] as const) {
    const h = r[field];
    if (!h || !isHex64(h)) problems.push(`receipt ${i}: allow without ${field} commitment`);
    else if (set.has(h)) problems.push(`receipt ${i}: ${label} reused across allows (commitment replay)`);
  }
  if (!r.spendCommitment || !isHex64(r.spendCommitment))
    problems.push(`receipt ${i}: allow without spend commitment`);
  if (r.certificateHash !== undefined) {
    if (!r.certNonceHash || !isHex64(r.certNonceHash))
      problems.push(`receipt ${i}: certificate presented on allow without cert burn commitment`);
    else if (tracked.certNonceHashes.has(r.certNonceHash))
      problems.push(`receipt ${i}: certificate nonce reused across allows (commitment replay)`);
  }
  if (r.tier >= 2) {
    if (!r.certificateHash) problems.push(`receipt ${i}: Tier ${r.tier} allow without certificate hash`);
    if (!r.approver || !policy.approversByName.has(r.approver) ||
        policy.approversByName.get(r.approver)!.revoked ||
        (r.stateSnapshot?.revokedApprovers ?? []).includes(r.approver))
      problems.push(`receipt ${i}: Tier ${r.tier} allow approver unknown/revoked`);
    if (!r.approvalNonceHash || !isHex64(r.approvalNonceHash))
      problems.push(`receipt ${i}: Tier ${r.tier} allow without approval burn commitment`);
    else if (tracked.approvalNonceHashes.has(r.approvalNonceHash))
      problems.push(`receipt ${i}: approval nonce reused across allows (commitment replay)`);
    if (!r.approvalRenderingHash || !isHex64(r.approvalRenderingHash))
      problems.push(`receipt ${i}: Tier ${r.tier} allow without WYSIWYS rendering hash`);
  }
}

function checkPayloadHashes(r: ApprovalReceipt, i: number, problems: string[],
  payload: AuditPayload, salt: string): void {
  const strict = strictKeys(payload, ["proposal","capabilityChain","approvalToken","certificate",
    "evidence","presenterProof","commitmentSalt"], `disclosed payload ${i}`);
  if (strict) { problems.push(strict); return; }
  const p = payload.proposal;
  if (!p || typeof p !== "object") { problems.push(`receipt ${i}: disclosed payload proposal missing`); return; }
  try { if (actionHashOf(p) !== r.payloadHash)
    problems.push(`receipt ${i}: disclosed proposal does not hash to payloadHash`); }
  catch { problems.push(`receipt ${i}: disclosed proposal unhashable`); }
  try { if (hashJson(p.args) !== r.argsHash) problems.push(`receipt ${i}: disclosed args do not hash to argsHash`); }
  catch { problems.push(`receipt ${i}: disclosed args unhashable`); }
  try { if (presentationHashOf(payload) !== r.presentationHash)
    problems.push(`receipt ${i}: disclosed presentation does not hash to presentationHash`); }
  catch { problems.push(`receipt ${i}: disclosed presentation unhashable`); }
  if (p.agentId !== r.agentId || p.callId !== r.callId || p.tool !== r.tool ||
      p.action !== r.action || p.effect !== r.effect)
    problems.push(`receipt ${i}: receipt metadata does not match disclosed proposal`);
  const hashField = (value: string | undefined, field: "recipientHash" | "amountHash" | "mintHash",
    label: string) => {
    const expected = value === undefined ? undefined
      : saltedCommitmentOf(label, value, salt);
    if (expected !== r[field]) problems.push(`receipt ${i}: ${field} does not match disclosed ${label}`);
  };
  hashField(p.recipient, "recipientHash", "recipient");
  hashField(p.amount, "amountHash", "amount");
  hashField(p.mint, "mintHash", "mint");
  if ((p.modelReceipt?.outputHash ?? undefined) !== r.modelOutputHash)
    problems.push(`receipt ${i}: modelOutputHash does not match disclosed proposal`);
  let evidenceHashes: string[] | null = null;
  try {
    const evVals = plainArrayValues(payload.evidence ?? [], "disclosed evidence", PLAIN_ARRAY_INTAKE_MAX);
    evidenceHashes = evVals.map((e) => {
      if (!e || typeof e !== "object") throw new Error("evidence entry not an object");
      return (e as { hash?: unknown }).hash as string;
    });
  } catch { problems.push(`receipt ${i}: disclosed evidence malformed`); }
  if (evidenceHashes !== null) {
    let match = false;
    try { match = canonicalJson([...evidenceHashes].sort()) ===
      canonicalJson([...(stringListValues(r.evidenceHashes) ?? [])].sort()); }
    catch { match = false; }
    if (!match) problems.push(`receipt ${i}: evidenceHashes mismatch with disclosed evidence`);
  }
  if (payload.certificate) {
    let certHash: string | null = null;
    try { certHash = hashJson(payload.certificate); } catch { certHash = null; }
    if (certHash === null) problems.push(`receipt ${i}: disclosed certificate unhashable`);
    else if (r.certificateHash !== certHash)
      problems.push(`receipt ${i}: certificateHash mismatch with disclosed certificate`);
  }
  if (!payload.certificate && r.certificateHash !== undefined)
    problems.push(`receipt ${i}: certificateHash present but no disclosed certificate`);
}

function checkAllowDisclosed(r: ApprovalReceipt, i: number, policy: CompiledPolicy,
  problems: string[], payload: AuditPayload,
  ctx: { spendEvents: SpendEvent[]; knownSpendByCommitment: Map<string, SpendEvent>;
    knownBurnExpiry: Map<string, number>; salt: string }): void {
  checkPayloadHashes(r, i, problems, payload, ctx.salt);
  const p = payload.proposal;
  if (!p || typeof p !== "object") return;
  const reg = policy.toolsByName.get(p.tool);
  if (!reg) return;
  const rule = policy.rulesByAction.get(p.action);
  if (!rule) { problems.push(`receipt ${i}: no policy rule for action`); return; }
  const effects = reg.effects;
  const amount = p.amount === undefined ? undefined : parseAmount(p.amount);
  if (p.amount !== undefined && amount === null) problems.push(`receipt ${i}: amount malformed`);
  const { recipientApplicable, amountApplicable, mintApplicable } = applicability(effects, p, rule);
  for (const k of Object.keys(p.args ?? {})) {
    if (!reg.allowedArgs.includes(k)) problems.push(`receipt ${i}: arg "${k}" not in registered arg schema`);
    const v = (p.args as Record<string, unknown>)[k];
    if (v !== null && typeof v === "object") problems.push(`receipt ${i}: arg "${k}" is a nested object/array`);
  }
  if (reg.amountArg && p.args[reg.amountArg] !== undefined && p.args[reg.amountArg] !== p.amount)
    problems.push(`receipt ${i}: args.${reg.amountArg} decoy does not equal proposal amount`);
  if (reg.recipientArg && p.args[reg.recipientArg] !== undefined && p.args[reg.recipientArg] !== p.recipient)
    problems.push(`receipt ${i}: args.${reg.recipientArg} decoy does not equal proposal recipient`);
  if (reg.mintArg && p.args[reg.mintArg] !== undefined && p.args[reg.mintArg] !== p.mint)
    problems.push(`receipt ${i}: args.${reg.mintArg} decoy does not equal proposal mint`);
  const forbid = matchForbid(policy, { action: p.action, tool: p.tool, recipient: p.recipient,
    effects, amount: amount ?? undefined, recipientApplicable, amountApplicable });
  if (forbid) problems.push(`receipt ${i}: allow matches forbid ${forbid.id}`);
  if (rule.maxAmount !== undefined && (amount === undefined || amount > parseAmount(rule.maxAmount)!))
    problems.push(`receipt ${i}: allow exceeds policy maxAmount`);
  if (rule.allowedRecipients && (!p.recipient || !rule.allowedRecipients.includes(p.recipient)))
    problems.push(`receipt ${i}: allow recipient outside allowlist`);
  if (rule.allowedMints && (!p.mint || !rule.allowedMints.includes(p.mint)))
    problems.push(`receipt ${i}: allow mint outside allowlist`);
  if (rule.allowedTools && !rule.allowedTools.includes(p.tool))
    problems.push(`receipt ${i}: allow tool outside allowlist`);
  const now = r.completedAt;
  if (amount !== undefined && amount > 0n) {
    if (rule.periodLimit &&
        windowSum(ctx.spendEvents, p.action, rule.periodSeconds!, now) + amount > parseAmount(rule.periodLimit)!)
      problems.push(`receipt ${i}: allow exceeds sliding period cap`);
    if (policy.doc.globalPeriodLimit &&
        windowSum(ctx.spendEvents, null, policy.doc.globalPeriodSeconds!, now) + amount > parseAmount(policy.doc.globalPeriodLimit)!)
      problems.push(`receipt ${i}: allow exceeds sliding global cap`);
  }
  const callCap = callCapFor(rule, amount ?? undefined);
  if (callCap && windowCount(ctx.spendEvents, p.action, callCap.seconds, now) + 1 > callCap.limit)
    problems.push(`receipt ${i}: allow exceeds call cap ${callCap.limit} per ${callCap.seconds}s`);
  // Capability + presenter.
  let covers = false; let capHash: string | undefined; let capTierCeiling: number | undefined;
  if (payload.capabilityChain) {
    const checked = verifyCapabilityChain(payload.capabilityChain, policy, now,
      new Set(r.stateSnapshot?.revokedCaps ?? []));
    if (!checked.ok) problems.push(`receipt ${i}: capability chain does not verify (${checked.reason})`);
    else {
      capHash = checked.chainHash; capTierCeiling = checked.leaf!.tierCeiling;
      if (checked.leaf!.holder !== p.agentId) problems.push(`receipt ${i}: leaf holder is not the presenting agent`);
      covers = capabilityCovers(checked.leaf!, { action: p.action, tool: p.tool, effects,
        recipient: p.recipient, mint: p.mint, amount: amount ?? undefined,
        recipientApplicable, mintApplicable, amountApplicable });
    }
  }
  if ((r.capabilityHash ?? undefined) !== capHash) problems.push(`receipt ${i}: capabilityHash mismatch`);
  if (!payload.presenterProof) problems.push(`receipt ${i}: allow without disclosed presenter proof`);
  else {
    const doc = payload.presenterProof.doc;
    const agent = policy.agentsById.get(p.agentId);
    if (!agent || agent.revoked || doc.holder !== p.agentId || doc.agentId !== p.agentId ||
        doc.callId !== p.callId || doc.actionHash !== r.payloadHash ||
        doc.capabilityChainHash !== (capHash ?? null) ||
        doc.policyHash !== policy.policyHash ||
        doc.holderPublicKeyHex !== agent.publicKeyHex ||
        payload.presenterProof.signer !== p.agentId ||
        payload.presenterProof.publicKeyHex !== agent.publicKeyHex ||
        !verifyDoc(agent.publicKeyHex, DOMAINS.presenter, doc, payload.presenterProof.signatureHex))
      problems.push(`receipt ${i}: presenter proof does not verify/bind (incl. policy hash)`);
    if (!Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) ||
        doc.issuedAt > now || now > doc.expiresAt ||
        doc.expiresAt - doc.issuedAt > policy.doc.approvalMaxAgeMs)
      problems.push(`receipt ${i}: presenter proof expired/future/overlong at receipt time`);
    if (r.presenterNonceHash !== burnHashOf("presenter", `${p.agentId}:${doc.nonce}`, ctx.salt))
      problems.push(`receipt ${i}: presenterNonceHash does not match disclosed proof`);
    ctx.knownBurnExpiry.set(burnHashOf("presenter", `${p.agentId}:${doc.nonce}`, ctx.salt), doc.expiresAt);
  }
  if (r.callHash !== burnHashOf("call", `${p.agentId}:${p.callId}`, ctx.salt))
    problems.push(`receipt ${i}: callHash does not match disclosed proposal`);
  if (payload.certificate) {
    const c = payload.certificate;
    if (r.certNonceHash !== burnHashOf("cert", `${p.agentId}:${c.nonce}`, ctx.salt))
      problems.push(`receipt ${i}: certNonceHash does not match disclosed certificate`);
    ctx.knownBurnExpiry.set(burnHashOf("cert", `${p.agentId}:${c.nonce}`, ctx.salt), c.expiresAt);
    if (!Number.isSafeInteger(c.expiresAt) || now > c.expiresAt ||
        c.expiresAt - now > policy.doc.approvalMaxAgeMs)
      problems.push(`receipt ${i}: certificate expired or expiry too far out at receipt time`);
    if (c.policyHash !== policy.policyHash) problems.push(`receipt ${i}: certificate policy hash mismatch`);
    if (c.actionHash !== r.payloadHash || c.agentId !== p.agentId || c.callId !== p.callId ||
        c.evidenceHash !== evidenceHashOf(payload.evidence ?? []) ||
        c.capabilityChainHash !== (capHash ?? null) || c.allowanceHash !== r.allowanceHash)
      problems.push(`receipt ${i}: certificate binding mismatch`);
    if (r.tier >= 2 && c.tier !== r.tier) problems.push(`receipt ${i}: certificate tier mismatch`);
  }
  const expected = deriveTier({ policy, effects, action: p.action,
    irreversibleOnPerson: p.irreversibleOnPerson, reg, amount: amount ?? undefined,
    capabilityTierCeiling: capTierCeiling,
    capabilityPresent: payload.capabilityChain !== undefined, covers });
  if (r.tier !== expected) problems.push(`receipt ${i}: tier ${r.tier} inconsistent with registry effects/capability (expected ${expected})`);
  const evidence = payload.evidence ?? [];
  for (const ev of evidence) {
    const v = checkEvidence(ev, policy, Math.min(r.tier, 3) as 0 | 1 | 2 | 3, now,
      { runtimeRevokedApprovers: r.stateSnapshot?.revokedApprovers ?? [] });
    if (v.status !== "ok") problems.push(`receipt ${i}: evidence ${v.status}: ${v.reason}`);
  }
  if (r.tier >= 2) {
    const required = r.tier === 3 ? policy.doc.evidence.requiredTier3 : policy.doc.evidence.requiredTier2;
    const used = new Set<string>();
    for (const k of required) {
      const h = evidence.find((e) => e.kind === k && !used.has(e.hash))?.hash;
      if (!h) problems.push(`receipt ${i}: required ${k} evidence missing`); else used.add(h);
    }
    const token = payload.approvalToken;
    if (!token) problems.push(`receipt ${i}: Tier ${r.tier} allow without disclosed approval token`);
    else {
      const doc = token.doc;
      const approver = policy.approversByName.get(doc.approver);
      if (!approver || approver.revoked || (r.stateSnapshot?.revokedApprovers ?? []).includes(doc.approver))
        problems.push(`receipt ${i}: approver unknown/revoked`);
      else if (token.publicKeyHex !== approver.publicKeyHex ||
          !verifyDoc(approver.publicKeyHex, DOMAINS.approval, doc, token.signatureHex))
        problems.push(`receipt ${i}: approval signature does not verify`);
      const rendering = (doc.tier === 2 || doc.tier === 3)
        ? approvalRenderingFor({ proposal: p, effectiveEffects: effects, tier: doc.tier,
            expiresAt: doc.expiresAt, approver: doc.approver, policy, evidence,
            capabilityChainHash: capHash ?? null, capabilityTierCeiling: capTierCeiling })
        : "";
      if (doc.v !== 4 || doc.agentId !== p.agentId || doc.callId !== p.callId ||
          doc.actionHash !== r.payloadHash || doc.policyHash !== policy.policyHash ||
          doc.tier !== r.tier || doc.action !== p.action || doc.tool !== p.tool ||
          doc.effect !== p.effect ||
          canonicalJson(doc.effectiveEffects) !== canonicalJson(effects) ||
          doc.recipient !== (p.recipient ?? null) || doc.amount !== (p.amount ?? null) ||
          doc.mint !== (p.mint ?? null) || doc.capabilityChainHash !== (capHash ?? null) ||
          doc.evidenceHash !== evidenceHashOf(evidence) ||
          doc.modelOutputHash !== (p.modelReceipt?.outputHash ?? null) ||
          doc.rendering !== rendering || doc.renderingHash !== hashJson({ rendering }) ||
          r.approvalRenderingHash !== doc.renderingHash ||
          token.signer !== doc.approver || doc.approver !== r.approver)
        problems.push(`receipt ${i}: approval binding mismatch (incl. WYSIWYS rendering)`);
      if (doc.issuedAt > now || now > doc.expiresAt || now - doc.issuedAt > policy.doc.approvalMaxAgeMs ||
          doc.expiresAt - doc.issuedAt > policy.doc.approvalMaxAgeMs)
        problems.push(`receipt ${i}: approval not fresh at receipt time`);
      if (policy.doc.revokedNonces.includes(`${doc.approver}:${doc.nonce}`))
        problems.push(`receipt ${i}: approval nonce is policy-revoked`);
      if (r.approvalNonceHash !== burnHashOf("approval", `${doc.approver}:${doc.nonce}`, ctx.salt))
        problems.push(`receipt ${i}: approvalNonceHash does not match disclosed token`);
      ctx.knownBurnExpiry.set(burnHashOf("approval", `${doc.approver}:${doc.nonce}`, ctx.salt), doc.expiresAt);
      for (const ev of evidence)
        if (doc.issuedAt < ev.issuedAt)
          problems.push(`receipt ${i}: approval predates its evidence`);
    }
  }
  const spendEvent: SpendEvent = { action: p.action, amount: (amount ?? 0n).toString(),
    at: now, callKey: `${p.agentId}:${p.callId}` };
  if (r.spendCommitment !== spendCommitmentOf(spendEvent, ctx.salt))
    problems.push(`receipt ${i}: spendCommitment does not match disclosed spend event`);
  ctx.knownSpendByCommitment.set(spendCommitmentOf(spendEvent, ctx.salt), spendEvent);
  ctx.spendEvents.push(spendEvent);
}

/* ---------- Decision bundle: pinned trust roots, full-field compare ---------- */
export interface DecisionBundle {
  v: 3;
  /** Required plaintext warning; a bundle without it does not verify. */
  plaintextWarning: string;
  signedPolicy: Signed<PolicyDoc>;
  proposal: Proposal;
  capabilityChain?: Signed<CapabilityDoc>[];
  approvalToken?: Signed<ApprovalTokenDoc>;
  evidence?: EvidenceCommitment[];
  certificate?: ActionCertificate;
  presenterProof?: Signed<PresenterProofDoc>;
  evaluatedAt: number;
  maxFutureSkewMs?: number;
  maxNonAllowReceiptsPerHour?: number;
  /** Commitment salt, disclosed only in this audit bundle. */
  commitmentSalt: string;
  priorSpendEvents: SpendEvent[];
  priorState: { paused: boolean; revokedCaps: string[]; revokedApprovers: string[];
    spentNonces: string[]; spentCalls: string[]; spentCertNonces: string[];
    spentPresenterNonces: string[]; spentAdminNonces?: string[]; highWaterMs?: number;
    burnedAt?: Record<string, number>; pendingPrunedBurnHashes?: string[];
    pendingPrunedSpendCommitments?: string[]; pendingClockRecovery?: Signed<AdminDoc>;
    headHash?: string; recoveryFloorMs?: number;
    refusalWindowStart?: number; refusalCount?: number;
    sealedBySuccessor?: string };
  receipt: ApprovalReceipt;
}
const BUNDLE_KEYS = ["v","plaintextWarning","signedPolicy","proposal","capabilityChain","approvalToken",
  "evidence","certificate","presenterProof","evaluatedAt","maxFutureSkewMs","priorSpendEvents",
  "priorState","receipt","commitmentSalt","maxNonAllowReceiptsPerHour"];
const PRIOR_STATE_KEYS = ["paused","revokedCaps","revokedApprovers","spentNonces","spentCalls",
  "spentCertNonces","spentPresenterNonces","spentAdminNonces","highWaterMs","burnedAt",
  "pendingPrunedBurnHashes","pendingPrunedSpendCommitments","pendingClockRecovery","headHash",
  "recoveryFloorMs","refusalWindowStart","refusalCount","sealedBySuccessor"];

/** Build an audit bundle. Plaintext disclosure is explicit opt-in:
 * disclosePlaintext must be exactly true, and the bundle carries
 * PLAINTEXT_AUDIT_WARNING. There is no silent plaintext path. */
export function makeBundle(input: {
  signedPolicy: Signed<PolicyDoc>; result: GateResult; evaluatedAt: number;
  disclosePlaintext: true;
  maxFutureSkewMs?: number;
  maxNonAllowReceiptsPerHour?: number;
  commitmentSalt?: string;
  priorSpendEvents?: SpendEvent[];
  priorState?: DecisionBundle["priorState"];
}): DecisionBundle {
  if ((input as { disclosePlaintext?: unknown }).disclosePlaintext !== true)
    throw new Error("makeBundle requires disclosePlaintext: true (audit bundles contain plaintext; opt in explicitly)");
  const r = input.result.receipt;
  const payload = input.result.auditPayload;
  if (!payload) throw new Error("makeBundle: result has no audit payload (gate was not constructed with includeAuditPayload: true, or malformed intake; plaintext audit is opt-in only)");
  const commitmentSalt = payload.commitmentSalt ?? input.commitmentSalt;
  if (!commitmentSalt || !isHex64(commitmentSalt))
    throw new Error("makeBundle: audit payload carries no commitment salt (salt is disclosed only in the opted-in audit bundle)");
  if (input.commitmentSalt !== undefined && payload.commitmentSalt !== undefined &&
      input.commitmentSalt !== payload.commitmentSalt)
    throw new Error("makeBundle: commitmentSalt input disagrees with audit payload salt");
  return {
    v: 3, plaintextWarning: PLAINTEXT_AUDIT_WARNING,
    signedPolicy: input.signedPolicy, proposal: payload.proposal,
    ...(payload.capabilityChain ? { capabilityChain: payload.capabilityChain } : {}),
    ...(payload.approvalToken ? { approvalToken: payload.approvalToken } : {}),
    ...(payload.evidence ? { evidence: payload.evidence } : {}),
    ...(payload.certificate ? { certificate: payload.certificate } : {}),
    ...(payload.presenterProof ? { presenterProof: payload.presenterProof } : {}),
    evaluatedAt: input.evaluatedAt, commitmentSalt,
    ...(input.maxFutureSkewMs !== undefined ? { maxFutureSkewMs: input.maxFutureSkewMs } : {}),
    ...(input.maxNonAllowReceiptsPerHour !== undefined
      ? { maxNonAllowReceiptsPerHour: input.maxNonAllowReceiptsPerHour } : {}),
    priorSpendEvents: input.priorSpendEvents ?? [],
    priorState: input.priorState ?? { paused: r.stateSnapshot.paused,
      revokedCaps: r.stateSnapshot.revokedCaps, revokedApprovers: r.stateSnapshot.revokedApprovers,
      spentNonces: [], spentCalls: [], spentCertNonces: [], spentPresenterNonces: [],
      spentAdminNonces: [], highWaterMs: 0 },
    receipt: r,
  };
}

export interface BundlePins {
  trustedIssuers?: { get(k: string): string | undefined };
  pinnedPolicyHash?: string;
  pinnedCheckerPublicKeyHex?: string;
  allowUnsignedTestReceipts?: boolean;
}
export interface BundleCheck { ok: boolean; problems: string[];
  reproducedVerdict?: string; reproducedTier?: number; reproducedReasonCode?: string; }

export function verifyBundle(bundleIn: unknown, pinsIn: BundlePins | null = {}): BundleCheck {
  try {
    return verifyBundleInner(bundleIn, pinsIn);
  } catch (e) {
    return { ok: false, problems: [`bundle verification failed closed: ${errorText(e)}`] };
  }
}

function verifyBundleInner(bundleIn: unknown, pinsIn: BundlePins | null): BundleCheck {
  const problems: string[] = [];
  const pinsObj = pinsIn === null ? null : snapshotPlainObject(pinsIn, "pins", problems);
  const pins = (pinsObj ?? {}) as BundlePins;
  if (pinsObj) {
    const strict = strictKeys(pinsObj, ["trustedIssuers","pinnedPolicyHash",
      "pinnedCheckerPublicKeyHex","allowUnsignedTestReceipts"], "pins");
    if (strict) problems.push(strict);
  }
  let bundle: DecisionBundle;
  try {
    if (!bundleIn || typeof bundleIn !== "object" || Array.isArray(bundleIn))
      return { ok: false, problems: [...problems, "bundle is not an object"] };
    bundle = snapshotFreeze(bundleIn) as DecisionBundle;
  } catch (e) { return { ok: false, problems: [...problems, `bundle malformed: ${errorText(e)}`] }; }
  const strict = strictKeys(bundle, BUNDLE_KEYS, "bundle");
  if (strict) problems.push(strict + " (trust roots are pinned by the verifier, never bundle-carried)");
  if (bundle.v !== 3) problems.push("bundle version must be 3");
  if (bundle.plaintextWarning !== PLAINTEXT_AUDIT_WARNING)
    problems.push("bundle plaintext warning missing/altered (plaintext audit bundles must carry the warning)");
  if (!pins.trustedIssuers || typeof pins.trustedIssuers.get !== "function")
    problems.push("pinned trusted issuers required: a bundle cannot certify its own policy");
  if (!pins.pinnedPolicyHash || !isHex64(pins.pinnedPolicyHash)) problems.push("pinned policy hash required");
  if (!pins.pinnedCheckerPublicKeyHex || !isHex64(pins.pinnedCheckerPublicKeyHex))
    problems.push("pinned checker public key required");
  if (!Number.isSafeInteger(bundle.evaluatedAt)) problems.push("bundle evaluatedAt must be a safe integer");
  if (bundle.maxFutureSkewMs !== undefined &&
      (!Number.isSafeInteger(bundle.maxFutureSkewMs) || bundle.maxFutureSkewMs < 0))
    problems.push("bundle maxFutureSkewMs malformed");
  if (bundle.maxNonAllowReceiptsPerHour !== undefined &&
      (!Number.isSafeInteger(bundle.maxNonAllowReceiptsPerHour) ||
       bundle.maxNonAllowReceiptsPerHour <= 0))
    problems.push("bundle maxNonAllowReceiptsPerHour malformed");
  if (!isHex64(bundle.commitmentSalt))
    problems.push("bundle commitmentSalt required (hex64; salt disclosed only in the audit bundle)");
  const spendProblem = spendEventsProblem(bundle.priorSpendEvents);
  if (spendProblem) problems.push(`bundle prior${spendProblem}`);
  const priorStrict = strictKeys(bundle.priorState, PRIOR_STATE_KEYS, "bundle priorState");
  if (priorStrict) problems.push(priorStrict + " (strict schema; extra priorState fields are refused)");
  else {
    const ps = bundle.priorState as unknown as Record<string, unknown>;
    if (typeof ps.paused !== "boolean") problems.push("bundle priorState.paused must be boolean");
    for (const f of ["revokedCaps","revokedApprovers","spentNonces","spentCalls",
      "spentCertNonces","spentPresenterNonces","spentAdminNonces",
      "pendingPrunedBurnHashes","pendingPrunedSpendCommitments"])
      if (ps[f] !== undefined && !isStringList(ps[f]))
        problems.push(`bundle priorState.${f} must be a list of strings`);
    if (ps.highWaterMs !== undefined && !Number.isSafeInteger(ps.highWaterMs))
      problems.push("bundle priorState.highWaterMs must be a safe integer");
    if (ps.headHash !== undefined && !isHex64(ps.headHash))
      problems.push("bundle priorState.headHash must be hex64");
    if (ps.burnedAt !== undefined && (!ps.burnedAt || typeof ps.burnedAt !== "object" ||
        Array.isArray(ps.burnedAt) ||
        !Object.values(ps.burnedAt as Record<string, unknown>).every((x) => Number.isSafeInteger(x))))
      problems.push("bundle priorState.burnedAt malformed");
    for (const f of ["recoveryFloorMs","refusalWindowStart","refusalCount"])
      if (ps[f] !== undefined && !Number.isSafeInteger(ps[f]))
        problems.push(`bundle priorState.${f} must be a safe integer`);
    if (ps.sealedBySuccessor !== undefined && typeof ps.sealedBySuccessor !== "string")
      problems.push("bundle priorState.sealedBySuccessor must be string");
  }
  if (problems.length) return { ok: false, problems };
  let policy: CompiledPolicy;
  try { policy = compilePolicy(bundle.signedPolicy, pins.trustedIssuers!); }
  catch (e) { return { ok: false, problems: [`policy does not compile under pinned issuers: ${errorText(e)}`] }; }
  if (policy.policyHash !== pins.pinnedPolicyHash)
    problems.push("policy hash does not match the verifier pin (self-certifying bundle refused)");
  if (policy.doc.checkerPublicKeyHex !== pins.pinnedCheckerPublicKeyHex)
    problems.push("policy checker key does not match the verifier pin");
  const r = bundle.receipt;
  if (!r || typeof r !== "object") return { ok: false, problems: [...problems, "bundle receipt missing"] };
  const rStrict = strictKeys(r, APPROVAL_RECEIPT_KEYS as unknown as string[], "bundle receipt");
  if (rStrict) problems.push(rStrict);
  if (r.v !== 3 || r.kind !== "approval") problems.push("bundle receipt is not a hash-only approval receipt v3");
  if (r.receiptMark === "unsigned-halt") {
    problems.push("unsigned-halt bundle receipt is not evidence");
  } else if (r.receiptMark === "unsigned-test") {
    if (pins.allowUnsignedTestReceipts !== true)
      problems.push("unsigned-test bundle receipt rejected by default");
  } else if (r.receiptMark === "signed") {
    if (!receiptSignatureValid(r, pins.pinnedCheckerPublicKeyHex!))
      problems.push("receipt checker signature does not verify against the pinned checker key (tampered or fabricated)");
  } else problems.push("bundle receipt receiptMark missing/unknown");
  if (bundle.evaluatedAt !== r.completedAt && r.reasonCode !== "clock_future_skew")
    problems.push("evaluatedAt does not match receipt completedAt");
  const payload: AuditPayload = { commitmentSalt: bundle.commitmentSalt,
    proposal: bundle.proposal,
    ...(bundle.capabilityChain ? { capabilityChain: bundle.capabilityChain } : {}),
    ...(bundle.approvalToken ? { approvalToken: bundle.approvalToken } : {}),
    ...(bundle.evidence ? { evidence: bundle.evidence } : {}),
    ...(bundle.certificate ? { certificate: bundle.certificate } : {}),
    ...(bundle.presenterProof ? { presenterProof: bundle.presenterProof } : {}) };
  checkPayloadHashes(r, 0, problems, payload, bundle.commitmentSalt);

  const initial: PolicyState = { ...emptyPolicyState(),
    paused: bundle.priorState.paused === true,
    revokedCaps: bundle.priorState.revokedCaps ?? [],
    revokedApprovers: bundle.priorState.revokedApprovers ?? [],
    nonces: bundle.priorState.spentNonces ?? [],
    calls: bundle.priorState.spentCalls ?? [],
    certNonces: bundle.priorState.spentCertNonces ?? [],
    presenterNonces: bundle.priorState.spentPresenterNonces ?? [],
    adminNonces: bundle.priorState.spentAdminNonces ?? [],
    highWaterMs: bundle.priorState.highWaterMs ?? 0,
    burnedAt: bundle.priorState.burnedAt ?? {},
    pendingPrunedBurnHashes: bundle.priorState.pendingPrunedBurnHashes ?? [],
    pendingPrunedSpendCommitments: bundle.priorState.pendingPrunedSpendCommitments ?? [],
    ...(bundle.priorState.pendingClockRecovery
      ? { pendingClockRecovery: bundle.priorState.pendingClockRecovery } : {}),
    headHash: bundle.priorState.headHash ?? r.prevReceiptHash,
    recoveryFloorMs: bundle.priorState.recoveryFloorMs ?? 0,
    refusalWindowStart: bundle.priorState.refusalWindowStart ?? 0,
    refusalCount: bundle.priorState.refusalCount ?? 0,
    ...(bundle.priorState.sealedBySuccessor
      ? { sealedBySuccessor: bundle.priorState.sealedBySuccessor } : {}),
    spendEvents: bundle.priorSpendEvents ?? [] };
  if (r.stateHash !== stateHashOf(initial, bundle.commitmentSalt))
    problems.push("bundle prior state does not match the signed receipt stateHash (asserted prior spend/nonces refused)");
  const store = new InMemoryAuthorityStore({ initial: { [policy.policyHash]: initial } });
  const gate = ApprovalGate.forUnsignedReplay_TEST_ONLY(policy, { store,
    now: () => bundle.evaluatedAt, commitmentSalt: bundle.commitmentSalt,
    ...(bundle.maxFutureSkewMs !== undefined ? { maxFutureSkewMs: bundle.maxFutureSkewMs } : {}),
    ...(bundle.maxNonAllowReceiptsPerHour !== undefined
      ? { maxNonAllowReceiptsPerHour: bundle.maxNonAllowReceiptsPerHour } : {}) });
  const result = gate.evaluate(bundle.proposal, {
    ...(bundle.capabilityChain ? { capabilityChain: bundle.capabilityChain } : {}),
    ...(bundle.approvalToken ? { approvalToken: bundle.approvalToken } : {}),
    ...(bundle.evidence ? { evidence: bundle.evidence } : {}),
    ...(bundle.certificate ? { certificate: bundle.certificate } : {}),
    ...(bundle.presenterProof ? { presenterProof: bundle.presenterProof } : {}),
  });
  if (result.receipt.receiptMark !== "unsigned-test")
    problems.push("replay gate did not produce an unsigned-test receipt");
  // Full-field comparison: every receipt field except chain position, the
  // checker signature (verified above against the pin), and receiptMark
  // (carried signed vs reproduced unsigned-test, both checked above).
  const reproduced = result.receipt as unknown as Record<string, unknown>;
  const carried = r as unknown as Record<string, unknown>;
  const keys = new Set([...Object.keys(reproduced), ...Object.keys(carried)]);
  for (const k of keys) {
    if (k === "prevReceiptHash" || k === "signatureHex" || k === "checkerPublicKeyHex" ||
        k === "receiptMark") continue;
    let a: string | null, b: string | null;
    try { a = reproduced[k] === undefined ? null : canonicalJson(reproduced[k]); }
    catch { a = "<unhashable>"; }
    try { b = carried[k] === undefined ? null : canonicalJson(carried[k]); }
    catch { b = "<unhashable>"; }
    if (a !== b) problems.push(`receipt field "${k}" mismatch: bundle ${b} reproduced ${a}`);
  }
  return { ok: problems.length === 0, problems, reproducedVerdict: result.verdict,
    reproducedTier: result.tier, reproducedReasonCode: result.reasonCode };
}
