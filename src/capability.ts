import { errorText, hashJson, plainArrayValues, PLAIN_ARRAY_INTAKE_MAX, PLAIN_ARRAY_LOG_MAX, isCleanString, isHex64, parseAmount, snapshotFreeze, strictKeys } from "./canonical.ts";
import { DOMAINS, signed, signedEnvelopeProblem, verifyDoc, type KeyPair, type Signed } from "./keys.ts";
import { EFFECTS, type CompiledPolicy, type EffectClass } from "./policy.ts";

/** Attenuated capability, Round 2. Holder is a registered agentId; the gate
 * additionally requires a presenter proof-of-possession by the leaf holder,
 * so possessing an ancestor document no longer regains ancestor authority. */
export interface CapabilityDoc {
  v: 3; id: string; parentId?: string; policyHash: string;
  holder: string; holderPublicKeyHex: string;
  actions: string[]; tools?: string[]; effects?: EffectClass[];
  maxAmount: string; recipients?: string[]; mints?: string[];
  notBefore: number; expiresAt: number;
  tierCeiling: 0 | 1 | 2; delegationDepthRemaining: number;
}
export class CapabilityError extends Error {}
const CAP_KEYS = ["v","id","parentId","policyHash","holder","holderPublicKeyHex","actions","tools",
  "effects","maxAmount","recipients","mints","notBefore","expiresAt","tierCeiling","delegationDepthRemaining"];

/** Plain string list or null: subclass/string includes-lies must never
 * widen coverage or narrowing (v0.7.5 reverse audit). */
function stringList(v: unknown): string[] | null {
  try {
    const a = plainArrayValues(v, "capability list", PLAIN_ARRAY_INTAKE_MAX);
    return a.every((x) => typeof x === "string") ? a as string[] : null;
  } catch { return null; }
}
function subset(child?: string[], parent?: string[]): boolean {
  if (parent === undefined) return true;
  if (child === undefined) return false;
  const c = stringList(child), par = stringList(parent);
  if (!c || !par) return false;
  const parSet = new Set(par); return c.every((x) => parSet.has(x));
}
export function isNarrowing(parent: CapabilityDoc, child: CapabilityDoc): string | null {
  try { return isNarrowingInner(parent, child); }
  catch { return "capability doc is not plain data"; }
}
function isNarrowingInner(parent: CapabilityDoc, child: CapabilityDoc): string | null {
  if (!parent || !child || typeof parent !== "object" || typeof child !== "object")
    return "capability doc is not plain data";
  if (child.parentId !== parent.id) return "child parentId does not name the parent capability";
  if (child.policyHash !== parent.policyHash) return "child policyHash differs from parent";
  if (!subset(child.actions, parent.actions)) return "child widens actions";
  if (!subset(child.tools, parent.tools)) return "child widens tools";
  if (!subset(child.effects, parent.effects)) return "child widens effects";
  if (!subset(child.recipients, parent.recipients)) return "child widens recipients";
  if (!subset(child.mints, parent.mints)) return "child widens mints";
  const cm = parseAmount(child.maxAmount), pm = parseAmount(parent.maxAmount);
  if (cm === null || pm === null) return "capability amount is not a base-units integer string";
  if (cm > pm) return "child widens maxAmount";
  for (const d of [parent, child])
    if (!Number.isSafeInteger(d.notBefore) || !Number.isSafeInteger(d.expiresAt) ||
        ![0,1,2].includes(d.tierCeiling) ||
        !Number.isSafeInteger(d.delegationDepthRemaining) || d.delegationDepthRemaining < 0)
      return "capability numeric fields malformed";
  if (child.notBefore < parent.notBefore) return "child widens validity start";
  if (child.expiresAt > parent.expiresAt) return "child widens expiry";
  if (child.tierCeiling > parent.tierCeiling) return "child widens tier ceiling";
  if (child.delegationDepthRemaining >= parent.delegationDepthRemaining) return "child does not consume delegation depth";
  return null;
}
function validateDocShape(doc: CapabilityDoc): string | null {
  const strict = strictKeys(doc, CAP_KEYS, "capability doc");
  if (strict) return strict;
  if (doc.v !== 3) return "capability version must be 3";
  if (!isCleanString(doc.id) || !isCleanString(doc.holder)) return "capability id and holder required (clean strings)";
  if (!isHex64(doc.policyHash)) return "capability policyHash must be hex64";
  if (!isHex64(doc.holderPublicKeyHex)) return "holderPublicKeyHex must be hex64";
  for (const f of ["actions","tools","recipients","mints"] as const) {
    const v = doc[f];
    if (v === undefined) { if (f === "actions") return "capability actions required"; continue; }
    if (!Array.isArray(v) || v.length === 0) return `capability ${f} must be non-empty`;
    if (new Set(v).size !== v.length) return `capability ${f} contain duplicates`;
    for (const x of v) if (!isCleanString(x)) return `capability ${f} entries must be clean strings`;
  }
  if (doc.effects) {
    if (!Array.isArray(doc.effects) || doc.effects.length === 0) return "capability effects must be non-empty";
    for (const e of doc.effects) if (!EFFECTS.includes(e) || e === "unknown") return `bad effect ${e}`;
  }
  if (parseAmount(doc.maxAmount) === null) return "maxAmount is not a base-units integer string";
  if (!Number.isSafeInteger(doc.notBefore) || !Number.isSafeInteger(doc.expiresAt) || !(doc.expiresAt > doc.notBefore))
    return "capability expiry must be after notBefore";
  if (doc.tierCeiling !== 0 && doc.tierCeiling !== 1 && doc.tierCeiling !== 2)
    return "tierCeiling must be 0, 1, or 2 (Tier 3 is never delegable)";
  if (!Number.isInteger(doc.delegationDepthRemaining) || doc.delegationDepthRemaining < 0)
    return "delegationDepthRemaining must be a non-negative integer";
  return null;
}
export function mintCapability(signerKey: KeyPair, doc: CapabilityDoc,
  opts: { parent?: CapabilityDoc; policy?: CompiledPolicy } = {}): Signed<CapabilityDoc> {
  let snap: CapabilityDoc;
  try { snap = snapshotFreeze(doc); } catch (e) { throw new CapabilityError(`mint refused: ${errorText(e)}`); }
  const shape = validateDocShape(snap);
  if (shape) throw new CapabilityError(`mint refused: ${shape}`);
  if (opts.parent) {
    const widening = isNarrowing(opts.parent, snap);
    if (widening) throw new CapabilityError(`mint refused, delegation only narrows: ${widening}`);
    if (signerKey.publicKeyHex !== opts.parent.holderPublicKeyHex)
      throw new CapabilityError("mint refused: signer is not the parent holder");
  } else if (snap.parentId !== undefined) {
    throw new CapabilityError("mint refused: child capability minted without parent for narrowing check");
  }
  if (opts.policy) {
    if (snap.policyHash !== opts.policy.policyHash) throw new CapabilityError("mint refused: capability not bound to this policy hash");
    if (!opts.parent && signerKey.publicKeyHex !== opts.policy.issuerPublicKeyHex)
      throw new CapabilityError("mint refused: root capability must be signed by the policy issuer");
    if (snap.delegationDepthRemaining > opts.policy.doc.maxDelegationDepth)
      throw new CapabilityError("mint refused: delegation depth exceeds policy maximum");
    const agent = opts.policy.agentsById.get(snap.holder);
    if (!agent || agent.revoked || agent.publicKeyHex !== snap.holderPublicKeyHex)
      throw new CapabilityError("mint refused: holder is not a registered non-revoked agent with that session key");
    for (const action of snap.actions)
      if (!opts.policy.rulesByAction.has(action)) throw new CapabilityError(`mint refused: action ${action} has no policy rule`);
    for (const tool of snap.tools ?? [])
      if (!opts.policy.toolsByName.has(tool)) throw new CapabilityError(`mint refused: tool ${tool} is not in the signed registry`);
  }
  const signerLabel = opts.parent ? opts.parent.holder : (opts.policy?.doc.issuer ?? signerKey.name);
  return { ...signed(signerKey, DOMAINS.capability, snap), signer: signerLabel };
}
export interface CapabilityChainResult { ok: boolean; reason?: string; leaf?: CapabilityDoc; chainHash?: string; }
export function chainHashOf(chain: Signed<CapabilityDoc>[]): string {
  return hashJson(plainArrayValues(chain, "capability chain", PLAIN_ARRAY_LOG_MAX)
    .map((c) => hashJson((c as Signed<CapabilityDoc>).doc)));
}
export function verifyCapabilityChain(chain: Signed<CapabilityDoc>[], policy: CompiledPolicy, now: number,
  runtimeRevokedIds: ReadonlySet<string> = new Set()): CapabilityChainResult {
  try {
    if (!Number.isSafeInteger(now) || now < 0)
      return { ok: false, reason: "verification time malformed" };
    if (!Array.isArray(chain) || chain.length === 0) return { ok: false, reason: "empty capability chain" };
    chain = plainArrayValues(chain, "capability chain", (policy.doc.maxDelegationDepth ?? 0) + 1) as Signed<CapabilityDoc>[];
    if (chain.length - 1 > policy.doc.maxDelegationDepth)
      return { ok: false, reason: "capability chain exceeds policy maxDelegationDepth" };
    const revoked = new Set([...policy.doc.revokedCapabilityIds, ...runtimeRevokedIds]);
    const seenIds = new Set<string>();
    let expectedSignerKey = policy.issuerPublicKeyHex;
    let parent: CapabilityDoc | undefined;
    for (let i = 0; i < chain.length; i++) {
      const link = chain[i];
      const envProblem = signedEnvelopeProblem(link, DOMAINS.capability, `capability link ${i}`);
      if (envProblem) return { ok: false, reason: envProblem };
      const doc = link.doc;
      const shape = validateDocShape(doc);
      if (shape) return { ok: false, reason: `capability ${doc?.id ?? i}: ${shape}` };
      if (seenIds.has(doc.id)) return { ok: false, reason: `capability ${doc.id}: duplicate id in chain` };
      seenIds.add(doc.id);
      if (revoked.has(doc.id)) return { ok: false, reason: `capability ${doc.id}: revoked` };
      if (doc.policyHash !== policy.policyHash) return { ok: false, reason: `capability ${doc.id}: bound to a different policy hash` };
      const agent = policy.agentsById.get(doc.holder);
      if (!agent || agent.revoked || agent.publicKeyHex !== doc.holderPublicKeyHex)
        return { ok: false, reason: `capability ${doc.id}: holder is not a registered non-revoked agent with that session key` };
      const expectedSignerLabel = i === 0 ? policy.doc.issuer : parent!.holder;
      if (link.signer !== expectedSignerLabel)
        return { ok: false, reason: `capability ${doc.id}: signer label does not match ${expectedSignerLabel}` };
      if (link.publicKeyHex !== expectedSignerKey)
        return { ok: false, reason: `capability ${doc.id}: signer is not ${i === 0 ? "the policy issuer" : "the parent holder"}` };
      if (!verifyDoc(expectedSignerKey, DOMAINS.capability, doc, link.signatureHex))
        return { ok: false, reason: `capability ${doc.id}: signature does not verify` };
      if (i === 0 && doc.parentId !== undefined) return { ok: false, reason: "root capability names a parent" };
      if (doc.delegationDepthRemaining > policy.doc.maxDelegationDepth)
        return { ok: false, reason: `capability ${doc.id}: delegation depth exceeds policy maximum` };
      if (now < doc.notBefore) return { ok: false, reason: `capability ${doc.id}: not yet valid` };
      if (now > doc.expiresAt) return { ok: false, reason: `capability ${doc.id}: expired` };
      if (parent) {
        const widening = isNarrowing(parent, doc);
        if (widening) return { ok: false, reason: `capability ${doc.id}: ${widening}` };
      }
      parent = doc; expectedSignerKey = doc.holderPublicKeyHex;
    }
    return { ok: true, leaf: parent, chainHash: chainHashOf(chain) };
  } catch (e) { return { ok: false, reason: `capability chain malformed: ${errorText(e)}` }; }
}
/** Coverage, omission-safe: a bound dimension that is applicable to the
 * action but absent on the proposal does NOT cover. */
export function capabilityCovers(leaf: CapabilityDoc, p: {
  action: string; tool: string; effects: EffectClass[];
  recipient?: string; mint?: string; amount?: bigint;
  recipientApplicable: boolean; mintApplicable: boolean; amountApplicable: boolean;
}): boolean {
  try {
    if (!leaf || typeof leaf !== "object" || !p || typeof p !== "object") return false;
    const actions = stringList(leaf.actions);
    if (!actions || !actions.includes(p.action)) return false;
    if (leaf.tools !== undefined) {
      const tools = stringList(leaf.tools);
      if (!tools || !tools.includes(p.tool)) return false;
    }
    if (leaf.effects !== undefined) {
      const effects = stringList(leaf.effects);
      const wanted = stringList(p.effects);
      if (!effects || !wanted || !wanted.every((e) => effects.includes(e))) return false;
    }
    if (leaf.recipients !== undefined) {
      const recipients = stringList(leaf.recipients);
      if (!recipients) return false;
      if (p.recipient === undefined) { if (p.recipientApplicable) return false; }
      else if (!recipients.includes(p.recipient)) return false;
    }
    if (leaf.mints !== undefined) {
      const mints = stringList(leaf.mints);
      if (!mints) return false;
      if (p.mint === undefined) { if (p.mintApplicable) return false; }
      else if (!mints.includes(p.mint)) return false;
    }
    const max = parseAmount(leaf.maxAmount);
    if (max === null) return false;
    if (p.amount === undefined) {
      const effects = stringList(p.effects);
      if (p.amountApplicable && effects?.includes("money")) return false;
    } else if (typeof p.amount !== "bigint" || p.amount > max) return false;
    return true;
  } catch { return false; }
}
