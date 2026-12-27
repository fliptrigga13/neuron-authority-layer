import { parseAmount } from "./canonical.ts";
import type { CompiledPolicy, EffectClass, RiskTier, Rule, ToolRegistration } from "./policy.ts";
import type { SpendEvent } from "./store.ts";

/** Shared decision core (K2/K3). The gate and the offline log verifier
 * call these same functions, so a genuine disclosed log verifies by
 * construction. Honest fence: shared code is a consistency check, not
 * independent verification; a bug here is common-mode (gate and verifier
 * agree and both are wrong). Independence would need a second
 * implementation from a written spec. */

export interface TierInputs {
  policy: CompiledPolicy;
  effects: EffectClass[];
  action: string;
  irreversibleOnPerson?: boolean;
  reg?: ToolRegistration;
  amount?: bigint;
  /** Leaf capability tierCeiling, or undefined when no chain presented. */
  capabilityTierCeiling?: number;
  capabilityPresent: boolean;
  covers: boolean;
}

export function deriveTier(t: TierInputs): RiskTier {
  if (t.effects.includes("irreversible_person") || t.irreversibleOnPerson === true || t.reg?.irreversibleOnPerson)
    return 3;
  if (t.effects.some((e) => ["external_send", "data_release", "permission_change"].includes(e))) return 2;
  const rule = t.policy.rulesByAction.get(t.action);
  if (t.effects.length === 1 && t.effects[0] === "read") {
    // Precise spec: undefined ceiling grants nothing (fail closed to
    // Tier 2). A valid capability always carries tierCeiling 0|1|2;
    // undefined here means no ceiling was presented (RA pass2
    // differential divergence, now specified and regression-tested).
    if (t.capabilityPresent && t.covers &&
        [0,1,2].includes(t.capabilityTierCeiling as number)) return 0;
    if (!t.capabilityPresent && t.policy.doc.allowReadWithoutCapability) return 0;
    return 2; // read requires capability coverage (or signed exception)
  }
  const askOk = t.amount === undefined || t.amount === 0n ||
    rule?.askFirstAbove === undefined || t.amount <= parseAmount(rule.askFirstAbove)!;
  // K3: capability tierCeiling term lives here, once. Ceiling 0 routes Tier 2.
  if (askOk && t.capabilityPresent && t.covers &&
      [1,2].includes(t.capabilityTierCeiling as number) &&
      [1,2].includes(rule?.autoTierCeiling as number)) return 1;
  return 2;
}

export function preliminaryTier(policy: CompiledPolicy, effects: EffectClass[],
  amount: bigint | undefined, action: string): RiskTier {
  if (effects.includes("irreversible_person")) return 3;
  if (effects.some((e) => ["external_send", "data_release", "permission_change"].includes(e))) return 2;
  if (effects.length === 1 && effects[0] === "read") return 0;
  const rule = policy.rulesByAction.get(action);
  if (amount !== undefined && rule?.askFirstAbove !== undefined &&
      amount > parseAmount(rule.askFirstAbove)!) return 2;
  return 1;
}

export interface Applicability { recipientApplicable: boolean; amountApplicable: boolean; mintApplicable: boolean; }
export function applicability(effects: EffectClass[],
  p: { recipient?: string; amount?: string; mint?: string }, rule: Rule): Applicability {
  return {
    recipientApplicable: !(effects.length === 1 && effects[0] === "read") || p.recipient !== undefined,
    amountApplicable: effects.includes("money") || effects.includes("write_reversible") ||
      p.amount !== undefined || rule.maxAmount !== undefined || rule.askFirstAbove !== undefined,
    mintApplicable: effects.includes("money") || p.mint !== undefined,
  };
}

/** K2 single nonce-burn rule, all tiers: a certificate presented on an
 * allow is burned at ANY tier (single-use means single-use); an approval
 * token is burned only at Tier >= 2 (at Tier <= 1 it is validated, not
 * consumed, and the receipt carries no approver/nonce). Presenter nonce
 * and callId are always burned on allow. Gate commit and log-verifier
 * tracking both derive from this plan. */
export interface BurnPlan {
  burnCertificateNonce: boolean;
  burnApprovalNonce: boolean;
  burnPresenterNonce: boolean;
  burnCall: boolean;
}
export function burnPlanForAllow(input: {
  tier: RiskTier; certificatePresented: boolean; approvalTokenPresented: boolean;
}): BurnPlan {
  return {
    burnCertificateNonce: input.certificatePresented,
    burnApprovalNonce: input.tier >= 2 && input.approvalTokenPresented,
    burnPresenterNonce: true,
    burnCall: true,
  };
}

/** Sliding window rule (precise spec): an event counts iff
 * `event.at > effectiveNow - seconds*1000` (strict; the exact boundary
 * instant is excluded). There is deliberately NO upper bound: future-
 * dated events (poisoned clock) still count, so clock rollback/recovery
 * cannot refill a cap. effectiveNow is monotonic logical time
 * max(rawNow, highWaterMs, recoveryFloorMs) at the gate. */
export function windowSum(events: SpendEvent[], action: string | null,
  seconds: number, effectiveNow: number): bigint {
  let sum = 0n;
  // Malformed window inputs count everything (fail closed), never 0.
  if (!Number.isSafeInteger(seconds) || seconds < 0 ||
      !Number.isSafeInteger(effectiveNow) || effectiveNow < 0) seconds = Number.MAX_SAFE_INTEGER, effectiveNow = 0;
  if (!Array.isArray(events)) return sum;
  for (const e of events) {
    if (!e || typeof e !== "object") continue;
    if (action !== null && e.action !== action) continue;
    if (typeof e.at === "number" && e.at > effectiveNow - seconds * 1000)
      sum += parseAmount(e.amount) ?? 0n;
  }
  return sum;
}
export function windowCount(events: SpendEvent[], action: string,
  seconds: number, effectiveNow: number): number {
  if (!Number.isSafeInteger(seconds) || seconds < 0 ||
      !Number.isSafeInteger(effectiveNow) || effectiveNow < 0) seconds = Number.MAX_SAFE_INTEGER, effectiveNow = 0;
  if (!Array.isArray(events)) return 0;
  return events.filter((e) => e && typeof e === "object" && e.action === action &&
    typeof e.at === "number" && e.at > effectiveNow - seconds * 1000).length;
}

/** Call-rate cap (precise spec, README "Decision spec"): explicit
 * maxCallsPerPeriod always applies over periodSeconds. Otherwise a
 * default cap of DEFAULT_ZERO_AMOUNT_MAX_CALLS allows per
 * (periodSeconds ?? DEFAULT_CALL_WINDOW_SECONDS) applies to EVERY amount,
 * including positive amounts inside a spend cap (RA pass2 differential:
 * positive-amount call rate was previously unbounded inside the cap).
 * The count is allows (spend events) for the action in the window rule
 * above; refusals/escalations do not count here (they are bounded by the
 * gate refusal-receipt rate limit instead). */
export const DEFAULT_ZERO_AMOUNT_MAX_CALLS = 100;
export const DEFAULT_CALL_WINDOW_SECONDS = 3600;
export function callCapFor(rule: Rule, amount: bigint | undefined):
  { limit: number; seconds: number; isDefault: boolean } | null {
  if (rule.maxCallsPerPeriod !== undefined)
    return { limit: rule.maxCallsPerPeriod, seconds: rule.periodSeconds!, isDefault: false };
  void amount;
  return { limit: DEFAULT_ZERO_AMOUNT_MAX_CALLS,
    seconds: rule.periodSeconds ?? DEFAULT_CALL_WINDOW_SECONDS, isDefault: true };
}
