import { deepFreeze, errorText, hashJson, isCleanString, isHex64, parseAmount, snapshotFreeze, strictKeys } from "./canonical.ts";
import { DOMAINS, signedEnvelopeProblem, verifyDoc, type Signed } from "./keys.ts";

/** Signed policy compiler, Round 2. Adds: signed tool registry (effect is
 * derived, never caller-asserted), registered agent session keys, evidence
 * issuers, checker key, strict schemas, compiler footgun floors, deep
 * freeze, complete widening diff. */
export type RiskTier = 0 | 1 | 2 | 3 | 4;
export type EffectClass = "read" | "write_reversible" | "money" | "external_send" |
  "data_release" | "permission_change" | "irreversible_person" | "unknown";
export const EFFECTS: EffectClass[] = ["read","write_reversible","money","external_send",
  "data_release","permission_change","irreversible_person","unknown"];
export const EFFECT_SEVERITY: Record<EffectClass, number> = {
  read: 0, write_reversible: 1, money: 2, external_send: 3, data_release: 3,
  permission_change: 3, irreversible_person: 4, unknown: 5,
};
export type EvidenceKind = "model" | "tool" | "payment" | "memory" | "data";
export const EVIDENCE_KINDS: EvidenceKind[] = ["model","tool","payment","memory","data"];

export interface Approver { name: string; publicKeyHex: string; revoked?: boolean; }
export interface AgentRegistration { agentId: string; publicKeyHex: string; revoked?: boolean; }
export interface EvidenceIssuer { name: string; publicKeyHex: string; kinds: EvidenceKind[]; revoked?: boolean; }
export interface Rule {
  action: string; effects: EffectClass[];
  maxAmount?: string; askFirstAbove?: string;
  allowedRecipients?: string[]; allowedTools?: string[]; allowedMints?: string[];
  autoTierCeiling: 0 | 1; periodLimit?: string; periodSeconds?: number;
  maxCallsPerPeriod?: number;
}
export interface ToolRegistration {
  tool: string; action: string;
  /** Every effect this tool can cause. Tier is derived from the highest. */
  effects: EffectClass[];
  allowedArgs: string[];
  amountArg?: string; recipientArg?: string; mintArg?: string;
  irreversibleOnPerson?: boolean;
}
export interface ForbidRule {
  id: string; action?: string; tool?: string; recipient?: string;
  effect?: EffectClass; minAmount?: string; reason: string;
}
/** Signed mint label/decimals registry for WYSIWYS human units. A mint
 * with no entry renders as UNKNOWN human value; the approver must not
 * sign on amount alone. Decimals 0..18. */
export interface MintRegistration { mint: string; label: string; decimals: number; }
export interface EvidencePolicy {
  tier2MaxAgeMs: number; tier3MaxAgeMs: number;
  requiredTier2: EvidenceKind[]; requiredTier3: EvidenceKind[];
}
export interface PolicyDoc {
  v: 3; issuer: string; version: number; supersedesHash?: string;
  issuedAt: number; expiresAt: number; paused?: boolean;
  approvers: Approver[]; agents: AgentRegistration[];
  evidenceIssuers: EvidenceIssuer[]; checkerPublicKeyHex: string;
  allowReadWithoutCapability?: boolean;
  rules: Rule[]; toolRegistry: ToolRegistration[]; forbids: ForbidRule[];
  revokedCapabilityIds: string[]; revokedNonces: string[];
  maxDelegationDepth: number; approvalMaxAgeMs: number;
  evidence: EvidencePolicy;
  globalPeriodLimit?: string; globalPeriodSeconds?: number;
  mints?: MintRegistration[];
}
/** K4: read-only lookup with a truly private backing map. The real Map
 * never escapes, so Map.prototype.set.call(lookup, ...) has no Map internal
 * slots to write and throws; set/delete/clear throw; values handed out are
 * the deep-frozen policy-doc objects. Copy-on-read for iteration. */
export class FrozenLookup<K, V> implements Iterable<[K, V]> {
  readonly #map: Map<K, V>;
  constructor(entries: Iterable<[K, V]> = []) { this.#map = new Map(entries); Object.freeze(this); }
  get size(): number { return this.#map.size; }
  get(key: K): V | undefined { return this.#map.get(key); }
  has(key: K): boolean { return this.#map.has(key); }
  keys(): IterableIterator<K> { return [...this.#map.keys()][Symbol.iterator](); }
  values(): IterableIterator<V> { return [...this.#map.values()][Symbol.iterator](); }
  entries(): IterableIterator<[K, V]> { return [...this.#map.entries()][Symbol.iterator](); }
  [Symbol.iterator](): IterableIterator<[K, V]> { return this.entries(); }
  forEach(fn: (value: V, key: K) => void): void { for (const [k, v] of this.#map) fn(v, k); }
  set(): never { throw new Error("compiled policy lookup is frozen"); }
  delete(): never { throw new Error("compiled policy lookup is frozen"); }
  clear(): never { throw new Error("compiled policy lookup is frozen"); }
}
/** Back-compat name; no longer a Map subclass (that was the K4 hole). */
export { FrozenLookup as FrozenMap };
export interface CompiledPolicy {
  doc: PolicyDoc; policyHash: string; issuerPublicKeyHex: string;
  rulesByAction: FrozenLookup<string, Rule>;
  approversByName: FrozenLookup<string, Approver>;
  agentsById: FrozenLookup<string, AgentRegistration>;
  toolsByName: FrozenLookup<string, ToolRegistration>;
  evidenceIssuersByName: FrozenLookup<string, EvidenceIssuer>;
  warnings: readonly string[];
}
export class PolicyError extends Error {}
const bad = (m: string): never => { throw new PolicyError(m); };

function checkStringList(v: unknown, label: string, allowEmpty = false): void {
  if (!Array.isArray(v) || (!allowEmpty && v.length === 0)) bad(`${label}: must be a non-empty list`);
  const seen = new Set<string>();
  for (const x of v as unknown[]) {
    if (!isCleanString(x)) bad(`${label}: entries must be clean non-empty strings`);
    if (seen.has(x as string)) bad(`${label}: duplicate entry ${x}`);
    seen.add(x as string);
  }
}
function strict(obj: unknown, allowed: string[], label: string): void {
  const p = strictKeys(obj, allowed, label); if (p) bad(p);
}
const POLICY_KEYS = ["v","issuer","version","supersedesHash","issuedAt","expiresAt","paused","approvers",
  "agents","evidenceIssuers","checkerPublicKeyHex","allowReadWithoutCapability","rules","toolRegistry",
  "forbids","revokedCapabilityIds","revokedNonces","maxDelegationDepth","approvalMaxAgeMs","evidence",
  "globalPeriodLimit","globalPeriodSeconds","mints"];

export function compilePolicy(signedPolicy: Signed<PolicyDoc>, trustedIssuers: { get(k: string): string | undefined }): CompiledPolicy {
  let env: Signed<PolicyDoc>;
  try { env = snapshotFreeze(signedPolicy); } catch (e) { bad(`policy envelope malformed: ${errorText(e)}`); }
  const envProblem = signedEnvelopeProblem(env!, DOMAINS.policy, "policy");
  if (envProblem) bad(envProblem);
  if (!trustedIssuers || typeof trustedIssuers.get !== "function") bad("trusted issuers must be pinned by the caller");
  const doc = env!.doc;
  strict(doc, POLICY_KEYS, "policy doc");
  if (!isCleanString(doc.issuer)) bad("policy issuer must be a clean string");
  let trusted: string | undefined;
  try { trusted = trustedIssuers.get(doc.issuer); }
  catch { bad("trusted issuers lookup failed"); }
  if (!trusted) bad(`untrusted policy issuer: ${doc.issuer}`);
  if (env!.signer !== doc.issuer) bad("policy signer label does not match issuer");
  if (env!.publicKeyHex !== trusted) bad("policy signer key is not the trusted issuer key");
  if (!verifyDoc(trusted, DOMAINS.policy, doc, env!.signatureHex)) bad("policy signature does not verify");
  if (doc.v !== 3) bad("policy version field must be 3");
  if (!Number.isInteger(doc.version) || doc.version < 1) bad("policy version must be a positive integer");
  if (doc.supersedesHash !== undefined && !isHex64(doc.supersedesHash)) bad("supersedesHash must be hex64");
  if (!Number.isSafeInteger(doc.issuedAt) || !Number.isSafeInteger(doc.expiresAt) || !(doc.expiresAt > doc.issuedAt))
    bad("policy expiry must be after issue time");
  if (doc.expiresAt - doc.issuedAt > 366 * 86_400_000) bad("policy validity window exceeds 366 days");
  if (doc.paused !== undefined && typeof doc.paused !== "boolean") bad("paused must be boolean");
  if (doc.allowReadWithoutCapability !== undefined && typeof doc.allowReadWithoutCapability !== "boolean")
    bad("allowReadWithoutCapability must be boolean");
  if (!Number.isInteger(doc.maxDelegationDepth) || doc.maxDelegationDepth < 0 || doc.maxDelegationDepth > 16)
    bad("maxDelegationDepth must be an integer 0..16");
  if (!Number.isSafeInteger(doc.approvalMaxAgeMs) || doc.approvalMaxAgeMs <= 0 || doc.approvalMaxAgeMs > 86_400_000)
    bad("approvalMaxAgeMs must be in (0, 1 day]");
  if (!isHex64(doc.checkerPublicKeyHex)) bad("checkerPublicKeyHex must be hex64");
  if (doc.checkerPublicKeyHex === trusted) bad("checker key must differ from issuer key (separation of duties)");
  const ev = doc.evidence;
  strict(ev, ["tier2MaxAgeMs","tier3MaxAgeMs","requiredTier2","requiredTier3"], "evidence policy");
  if (!Number.isSafeInteger(ev.tier2MaxAgeMs) || !Number.isSafeInteger(ev.tier3MaxAgeMs) ||
      !(ev.tier2MaxAgeMs > 0) || !(ev.tier3MaxAgeMs > 0)) bad("evidence max ages must be positive safe integers");
  if (ev.tier3MaxAgeMs > ev.tier2MaxAgeMs) bad("tier3 evidence max age cannot exceed tier2");
  for (const [label, kinds] of [["requiredTier2", ev.requiredTier2], ["requiredTier3", ev.requiredTier3]] as const) {
    if (!Array.isArray(kinds)) bad(`evidence.${label} must be a list`);
    for (const k of kinds) if (!EVIDENCE_KINDS.includes(k)) bad(`evidence.${label}: unknown kind ${k}`);
    if (new Set(kinds).size !== kinds.length) bad(`evidence.${label}: duplicates`);
  }
  if ((doc.globalPeriodLimit === undefined) !== (doc.globalPeriodSeconds === undefined))
    bad("globalPeriodLimit and globalPeriodSeconds must appear together");
  if (doc.globalPeriodLimit !== undefined) {
    if (parseAmount(doc.globalPeriodLimit) === null) bad("globalPeriodLimit is not a base-units string");
    if (!Number.isInteger(doc.globalPeriodSeconds) || doc.globalPeriodSeconds! <= 0) bad("globalPeriodSeconds must be a positive integer");
    if (doc.globalPeriodSeconds! > 7 * 86400) bad("globalPeriodSeconds exceeds the 7d period retention horizon (spend history is retained that long so successor period lengthening stays effective)");
  }
  if (doc.mints !== undefined) {
    if (!Array.isArray(doc.mints)) bad("mints must be a list");
    const seenMints = new Set<string>();
    for (const m of doc.mints) {
      strict(m, ["mint","label","decimals"], "mint registration");
      if (!isCleanString(m.mint) || !isCleanString(m.label)) bad("mint registration needs clean mint and label");
      if (!Number.isInteger(m.decimals) || m.decimals < 0 || m.decimals > 18)
        bad(`mint ${m.mint}: decimals must be an integer 0..18`);
      if (seenMints.has(m.mint)) bad(`duplicate mint registration: ${m.mint}`);
      seenMints.add(m.mint);
    }
  }
  checkStringList(doc.revokedCapabilityIds, "revokedCapabilityIds", true);
  checkStringList(doc.revokedNonces, "revokedNonces", true);

  if (!Array.isArray(doc.approvers) || doc.approvers.length === 0) bad("policy must name at least one human approver");
  const approversByName = new Map<string, Approver>();
  const approverKeys = new Set<string>();
  for (const a of doc.approvers) {
    strict(a, ["name","publicKeyHex","revoked"], "approver");
    if (!isCleanString(a.name) || !isHex64(a.publicKeyHex)) bad(`bad approver entry: ${a.name}`);
    if (a.revoked !== undefined && typeof a.revoked !== "boolean") bad(`approver ${a.name}: revoked must be boolean`);
    if (approversByName.has(a.name)) bad(`duplicate approver: ${a.name}`);
    if (approverKeys.has(a.publicKeyHex)) bad(`approver key reused under two names: ${a.name}`);
    if (a.publicKeyHex === trusted) bad(`approver ${a.name} key equals issuer key (separation of duties refused)`);
    if (a.publicKeyHex === doc.checkerPublicKeyHex) bad(`approver ${a.name} key equals checker key`);
    approverKeys.add(a.publicKeyHex);
    approversByName.set(a.name, a);
  }
  if (!doc.approvers.some((a) => !a.revoked)) bad("policy must name at least one non-revoked approver");

  if (!Array.isArray(doc.agents) || doc.agents.length === 0) bad("policy must register at least one agent session key");
  const agentsById = new Map<string, AgentRegistration>();
  const agentKeys = new Set<string>();
  for (const a of doc.agents) {
    strict(a, ["agentId","publicKeyHex","revoked"], "agent registration");
    if (!isCleanString(a.agentId) || !isHex64(a.publicKeyHex)) bad(`bad agent registration: ${a.agentId}`);
    if (agentsById.has(a.agentId)) bad(`duplicate agentId: ${a.agentId}`);
    if (agentKeys.has(a.publicKeyHex)) bad(`agent key reused: ${a.agentId}`);
    if (a.publicKeyHex === trusted || a.publicKeyHex === doc.checkerPublicKeyHex || approverKeys.has(a.publicKeyHex))
      bad(`agent ${a.agentId} key collides with issuer/checker/approver key`);
    agentKeys.add(a.publicKeyHex);
    agentsById.set(a.agentId, a);
  }

  if (!Array.isArray(doc.evidenceIssuers)) bad("evidenceIssuers must be a list");
  const evidenceIssuersByName = new Map<string, EvidenceIssuer>();
  const evidenceIssuerKeys = new Set<string>();
  for (const e of doc.evidenceIssuers) {
    strict(e, ["name","publicKeyHex","kinds","revoked"], "evidence issuer");
    if (!isCleanString(e.name) || !isHex64(e.publicKeyHex)) bad(`bad evidence issuer: ${e.name}`);
    if (evidenceIssuersByName.has(e.name)) bad(`duplicate evidence issuer: ${e.name}`);
    if (!Array.isArray(e.kinds) || e.kinds.length === 0) bad(`evidence issuer ${e.name}: kinds required`);
    for (const k of e.kinds) if (!EVIDENCE_KINDS.includes(k)) bad(`evidence issuer ${e.name}: unknown kind ${k}`);
    if (e.publicKeyHex === trusted || e.publicKeyHex === doc.checkerPublicKeyHex || agentKeys.has(e.publicKeyHex))
      bad(`evidence issuer ${e.name} key collides with issuer/checker/agent key`);
    if (approverKeys.has(e.publicKeyHex))
      bad(`evidence issuer ${e.name} key equals an approver key (separation: approver cannot double as evidence issuer)`);
    if (evidenceIssuerKeys.has(e.publicKeyHex))
      bad(`evidence issuer key reused under two names: ${e.name}`);
    if (e.kinds.includes("memory"))
      bad(`evidence issuer ${e.name}: memory kind cannot be granted to an evidence issuer; memory evidence is signed only by the named approver`);
    evidenceIssuerKeys.add(e.publicKeyHex);
    evidenceIssuersByName.set(e.name, e);
  }

  if (!Array.isArray(doc.rules) || doc.rules.length === 0) bad("policy must contain at least one rule");
  const rulesByAction = new Map<string, Rule>();
  const warnings: string[] = [];
  let hasIrreversible = false; let hasTier2Effect = false;
  for (const rule of doc.rules) {
    strict(rule, ["action","effects","maxAmount","askFirstAbove","allowedRecipients","allowedTools",
      "allowedMints","autoTierCeiling","periodLimit","periodSeconds","maxCallsPerPeriod"], `rule ${rule.action}`);
    if (!isCleanString(rule.action)) bad("rule with empty/unclean action");
    if (rulesByAction.has(rule.action)) bad(`duplicate rule for action: ${rule.action}`);
    if (!Array.isArray(rule.effects) || rule.effects.length === 0) bad(`rule ${rule.action}: effects required`);
    if (new Set(rule.effects).size !== rule.effects.length) bad(`rule ${rule.action}: duplicate effects`);
    for (const e of rule.effects) if (!EFFECTS.includes(e) || e === "unknown") bad(`rule ${rule.action}: bad effect ${e}`);
    if (rule.effects.includes("irreversible_person")) hasIrreversible = true;
    if (rule.effects.some((e) => ["money","external_send","data_release","permission_change"].includes(e))) hasTier2Effect = true;
    if (rule.autoTierCeiling !== 0 && rule.autoTierCeiling !== 1)
      bad(`rule ${rule.action}: autoTierCeiling ${rule.autoTierCeiling} rejected. Policy may auto-allow at most Tier 1 (Article Zero).`);
    const highEffects = rule.effects.some((e) => ["external_send","data_release","permission_change","irreversible_person","read"].includes(e));
    if (highEffects && rule.autoTierCeiling !== 0)
      bad(`rule ${rule.action}: read/external/data/permission/irreversible rules must have autoTierCeiling 0`);
    for (const field of ["maxAmount","askFirstAbove","periodLimit"] as const)
      if (rule[field] !== undefined && parseAmount(rule[field]) === null)
        bad(`rule ${rule.action}: ${field} is not a base-units integer string`);
    if (rule.maxAmount !== undefined && rule.askFirstAbove !== undefined &&
        parseAmount(rule.askFirstAbove)! > parseAmount(rule.maxAmount)!)
      bad(`rule ${rule.action}: askFirstAbove exceeds maxAmount`);
    if ((rule.periodLimit === undefined) !== (rule.periodSeconds === undefined))
      bad(`rule ${rule.action}: periodLimit and periodSeconds must appear together`);
    if (rule.periodSeconds !== undefined && (!Number.isInteger(rule.periodSeconds) || rule.periodSeconds <= 0))
      bad(`rule ${rule.action}: periodSeconds must be a positive integer`);
    if (rule.periodSeconds !== undefined && rule.periodSeconds > 7 * 86400)
      bad(`rule ${rule.action}: periodSeconds exceeds the 7d period retention horizon (spend history is retained that long so successor period lengthening stays effective)`);
    if (rule.maxCallsPerPeriod !== undefined &&
        (!Number.isInteger(rule.maxCallsPerPeriod) || rule.maxCallsPerPeriod <= 0 || rule.periodSeconds === undefined))
      bad(`rule ${rule.action}: maxCallsPerPeriod needs periodSeconds and a positive integer`);
    if (rule.allowedRecipients !== undefined) checkStringList(rule.allowedRecipients, `rule ${rule.action} allowedRecipients`);
    if (rule.allowedTools !== undefined) checkStringList(rule.allowedTools, `rule ${rule.action} allowedTools`);
    if (rule.allowedMints !== undefined) checkStringList(rule.allowedMints, `rule ${rule.action} allowedMints`);
    // Footgun floors: ask-first without an aggregate cap is splitting bait.
    const hasAggregate = rule.periodLimit !== undefined || doc.globalPeriodLimit !== undefined;
    if (rule.askFirstAbove !== undefined && !hasAggregate)
      bad(`rule ${rule.action}: askFirstAbove requires an aggregate cap (periodLimit or globalPeriodLimit); splitting would defeat ask-first`);
    if (rule.effects.includes("money") && rule.autoTierCeiling === 1) {
      if (rule.maxAmount === undefined || rule.askFirstAbove === undefined ||
          rule.allowedRecipients === undefined || rule.allowedMints === undefined || !hasAggregate)
        bad(`rule ${rule.action}: auto-allowed money requires maxAmount, askFirstAbove, allowedRecipients, allowedMints, and an aggregate cap`);
    }
    if (rule.effects.includes("write_reversible") && rule.autoTierCeiling === 1 && rule.maxAmount === undefined)
      warnings.push(`rule ${rule.action}: auto-allowed write without maxAmount`);
    if (rule.effects.includes("money") && rule.autoTierCeiling === 0 && rule.maxAmount === undefined)
      warnings.push(`rule ${rule.action}: money rule with autoTierCeiling 0 and no maxAmount; Tier 2 approval is the only bound`);
    if (rule.effects.includes("write_reversible") && rule.autoTierCeiling === 1 &&
        rule.allowedRecipients === undefined && rule.periodLimit === undefined)
      warnings.push(`rule ${rule.action}: auto-allowed write with no recipient allowlist or period cap`);
    rulesByAction.set(rule.action, rule);
  }
  if (hasIrreversible && ev.requiredTier3.length === 0)
    bad("requiredTier3 cannot be empty while an irreversible_person class exists (Article Zero evidence floor)");
  if (hasTier2Effect && ev.requiredTier2.length === 0)
    warnings.push("requiredTier2 is empty while Tier 2 effects exist; Tier 2 approval will carry no required evidence");
  if (ev.tier2MaxAgeMs > 7 * 86_400_000 || ev.tier3MaxAgeMs > 86_400_000)
    warnings.push("evidence max age is very long (tier2 > 7d or tier3 > 1d); stale evidence window is a governance choice");
  for (const k of [...ev.requiredTier2, ...ev.requiredTier3]) {
    const signable = k === "memory" ? doc.approvers.some((a) => !a.revoked)
      : doc.evidenceIssuers.some((e) => !e.revoked && e.kinds.includes(k));
    if (!signable) warnings.push(`required evidence kind ${k} has no non-revoked signer able to issue it; that tier can never allow`);
  }
  if (doc.allowReadWithoutCapability) warnings.push("allowReadWithoutCapability: signed exception, reads need presenter proof but no capability");

  if (!Array.isArray(doc.toolRegistry) || doc.toolRegistry.length === 0) bad("toolRegistry required: effect is derived from the signed registry");
  const toolsByName = new Map<string, ToolRegistration>();
  for (const t of doc.toolRegistry) {
    strict(t, ["tool","action","effects","allowedArgs","amountArg","recipientArg","mintArg","irreversibleOnPerson"], `tool ${t.tool}`);
    if (!isCleanString(t.tool)) bad("tool registration with empty/unclean tool name");
    if (toolsByName.has(t.tool)) bad(`duplicate tool registration: ${t.tool}`);
    const rule = rulesByAction.get(t.action);
    if (!rule) bad(`tool ${t.tool}: action ${t.action} has no policy rule`);
    if (!Array.isArray(t.effects) || t.effects.length === 0) bad(`tool ${t.tool}: effects required`);
    if (new Set(t.effects).size !== t.effects.length) bad(`tool ${t.tool}: duplicate effects`);
    for (const e of t.effects) {
      if (!EFFECTS.includes(e) || e === "unknown") bad(`tool ${t.tool}: bad effect ${e}`);
      if (!rule!.effects.includes(e)) bad(`tool ${t.tool}: effect ${e} is outside rule ${t.action} effects`);
    }
    checkStringList(t.allowedArgs, `tool ${t.tool} allowedArgs`, true);
    for (const f of ["amountArg","recipientArg","mintArg"] as const)
      if (t[f] !== undefined && !t.allowedArgs.includes(t[f]!)) bad(`tool ${t.tool}: ${f} must be in allowedArgs`);
    if (t.irreversibleOnPerson !== undefined && typeof t.irreversibleOnPerson !== "boolean")
      bad(`tool ${t.tool}: irreversibleOnPerson must be boolean`);
    if (t.irreversibleOnPerson && !t.effects.includes("irreversible_person"))
      bad(`tool ${t.tool}: irreversibleOnPerson requires irreversible_person in effects`);
    if (t.effects.length > 1) warnings.push(`tool ${t.tool}: multi-effect ${t.effects.join("+")}; tier derived from highest effect`);
    const narrower = rule!.effects.filter((e) => !t.effects.includes(e));
    if (narrower.length) warnings.push(`tool ${t.tool}: effects narrower than rule ${t.action} (rule also declares ${narrower.join("+")}); registry honesty is human review`);
    toolsByName.set(t.tool, t);
  }
  for (const rule of doc.rules)
    if (![...toolsByName.values()].some((t) => t.action === rule.action))
      bad(`rule ${rule.action}: no registered tool can invoke it`);

  if (!Array.isArray(doc.forbids)) bad("forbids must be a list");
  const forbidIds = new Set<string>();
  for (const f of doc.forbids) {
    strict(f, ["id","action","tool","recipient","effect","minAmount","reason"], `forbid ${f.id}`);
    if (!isCleanString(f.id) || !isCleanString(f.reason)) bad("forbid rule needs clean id and reason");
    if (forbidIds.has(f.id)) bad(`duplicate forbid id: ${f.id}`);
    forbidIds.add(f.id);
    for (const field of ["action","tool","recipient"] as const)
      if (f[field] !== undefined && !isCleanString(f[field])) bad(`forbid ${f.id}: ${field} must be clean`);
    if (f.effect !== undefined && (!EFFECTS.includes(f.effect) || f.effect === "unknown")) bad(`forbid ${f.id}: bad effect`);
    if (f.minAmount !== undefined && parseAmount(f.minAmount) === null) bad(`forbid ${f.id}: bad minAmount`);
    if (!f.action && !f.tool && !f.recipient && !f.effect && f.minAmount === undefined)
      bad(`forbid ${f.id}: no matcher (would forbid everything; say so explicitly with effect or action)`);
  }
  try { deepFreeze(doc); } catch (e) { bad(`policy doc not plain data: ${errorText(e)}`); }
  let policyHash: string;
  try { policyHash = hashJson(doc); }
  catch (e) { bad(`policy doc not canonically hashable: ${errorText(e)}`); }
  return Object.freeze({
    doc, policyHash: policyHash!, issuerPublicKeyHex: trusted!,
    rulesByAction: new FrozenLookup(rulesByAction),
    approversByName: new FrozenLookup(approversByName),
    agentsById: new FrozenLookup(agentsById),
    toolsByName: new FrozenLookup(toolsByName),
    evidenceIssuersByName: new FrozenLookup(evidenceIssuersByName),
    warnings: Object.freeze(warnings),
  });
}

/** Forbid overrides permit. Unknown applicable dimension = match (fail
 * closed): a recipient/minAmount forbid matches when that dimension is
 * applicable to the action but absent on the proposal. */
export function matchForbid(policy: CompiledPolicy, p: {
  action: string; tool: string; recipient?: string; effects: EffectClass[];
  amount?: bigint; recipientApplicable: boolean; amountApplicable: boolean;
}): ForbidRule | null {
  for (const f of policy.doc.forbids) {
    if (f.action !== undefined && f.action !== p.action) continue;
    if (f.tool !== undefined && f.tool !== p.tool) continue;
    if (f.effect !== undefined && !p.effects.includes(f.effect)) continue;
    if (f.recipient !== undefined) {
      if (p.recipient === undefined) { if (!p.recipientApplicable) continue; }
      else if (f.recipient !== p.recipient) continue;
    }
    if (f.minAmount !== undefined) {
      if (p.amount === undefined) { if (!p.amountApplicable) continue; }
      else if (p.amount < parseAmount(f.minAmount)!) continue;
    }
    return f;
  }
  return null;
}

/* ---------- Policy update: no silent widening ---------- */
export interface PolicyDiff { widening: string[]; narrowing: string[]; }
const amt = (v?: string): bigint | null => (v === undefined ? null : parseAmount(v));
function listWidened(oldL?: string[], newL?: string[]): boolean {
  if (oldL === undefined) return false;
  if (newL === undefined) return true;
  return newL.some((x) => !oldL.includes(x));
}
export function diffPolicy(oldDoc: PolicyDoc, newDoc: PolicyDoc): PolicyDiff {
  try { return diffPolicyInner(oldDoc, newDoc); }
  catch { return { widening: ["policy doc malformed (treated as widening)"], narrowing: [] }; }
}
function diffPolicyInner(oldDoc: PolicyDoc, newDoc: PolicyDoc): PolicyDiff {
  if (!oldDoc || !newDoc || typeof oldDoc !== "object" || typeof newDoc !== "object")
    return { widening: ["policy doc malformed (treated as widening)"], narrowing: [] };
  const widening: string[] = []; const narrowing: string[] = [];
  const W = (s: string) => widening.push(s); const N = (s: string) => narrowing.push(s);
  if (newDoc.issuer !== oldDoc.issuer) W("issuer changed");
  if (newDoc.version <= oldDoc.version) W(`version did not increase (${oldDoc.version} -> ${newDoc.version})`);
  if (newDoc.issuedAt < oldDoc.issuedAt) W("issuedAt moved earlier (validity window widened at the start)");
  if (newDoc.expiresAt > oldDoc.expiresAt) W("policy expiry extended");
  else if (newDoc.expiresAt < oldDoc.expiresAt) N("policy expiry shortened");
  if (oldDoc.paused && !newDoc.paused) W("policy unpaused");
  if (!oldDoc.paused && newDoc.paused) N("policy paused");
  if (!oldDoc.allowReadWithoutCapability && newDoc.allowReadWithoutCapability) W("allowReadWithoutCapability enabled");
  if (oldDoc.allowReadWithoutCapability && !newDoc.allowReadWithoutCapability) N("allowReadWithoutCapability disabled");
  if (newDoc.checkerPublicKeyHex !== oldDoc.checkerPublicKeyHex) W("checker key changed");
  if (newDoc.maxDelegationDepth > oldDoc.maxDelegationDepth) W("maxDelegationDepth increased");
  if (newDoc.approvalMaxAgeMs > oldDoc.approvalMaxAgeMs) W("approvalMaxAgeMs increased");
  if (newDoc.evidence.tier2MaxAgeMs > oldDoc.evidence.tier2MaxAgeMs) W("evidence tier2 max age increased");
  if (newDoc.evidence.tier3MaxAgeMs > oldDoc.evidence.tier3MaxAgeMs) W("evidence tier3 max age increased");
  for (const k of oldDoc.evidence.requiredTier2) if (!newDoc.evidence.requiredTier2.includes(k)) W(`evidence requiredTier2 dropped ${k}`);
  for (const k of oldDoc.evidence.requiredTier3) if (!newDoc.evidence.requiredTier3.includes(k)) W(`evidence requiredTier3 dropped ${k}`);
  for (const k of newDoc.evidence.requiredTier2) if (!oldDoc.evidence.requiredTier2.includes(k)) N(`evidence requiredTier2 added ${k}`);
  for (const k of newDoc.evidence.requiredTier3) if (!oldDoc.evidence.requiredTier3.includes(k)) N(`evidence requiredTier3 added ${k}`);
  if (newDoc.maxDelegationDepth < oldDoc.maxDelegationDepth) N("maxDelegationDepth decreased");
  if (newDoc.approvalMaxAgeMs < oldDoc.approvalMaxAgeMs) N("approvalMaxAgeMs decreased");
  const gOld = amt(oldDoc.globalPeriodLimit), gNew = amt(newDoc.globalPeriodLimit);
  if (gOld !== null && (gNew === null || gNew > gOld)) W("globalPeriodLimit raised or dropped");
  if (oldDoc.globalPeriodSeconds !== undefined &&
      (newDoc.globalPeriodSeconds === undefined || newDoc.globalPeriodSeconds < oldDoc.globalPeriodSeconds))
    W("globalPeriodSeconds shortened or dropped (global cap refills faster)");
  for (const id of oldDoc.revokedCapabilityIds) if (!newDoc.revokedCapabilityIds.includes(id)) W(`capability ${id} un-revoked`);
  for (const n of oldDoc.revokedNonces) if (!newDoc.revokedNonces.includes(n)) W(`nonce ${n} un-revoked`);

  const oldApprovers = new Map(oldDoc.approvers.map((a) => [a.name, a]));
  for (const a of newDoc.approvers) {
    const o = oldApprovers.get(a.name);
    if (!o) W(`approver added: ${a.name}`);
    else {
      if (o.publicKeyHex !== a.publicKeyHex) W(`approver ${a.name} key changed`);
      if (o.revoked && !a.revoked) W(`approver ${a.name} un-revoked`);
      if (!o.revoked && a.revoked) W(`approver ${a.name} revoked in policy doc (governance change, like removal)`);
    }
  }
  for (const a of oldDoc.approvers) if (!newDoc.approvers.some((x) => x.name === a.name)) W(`approver removed: ${a.name} (governance change)`);

  const oldAgents = new Map(oldDoc.agents.map((a) => [a.agentId, a]));
  for (const a of newDoc.agents) {
    const o = oldAgents.get(a.agentId);
    if (!o) W(`agent registered: ${a.agentId}`);
    else {
      if (o.publicKeyHex !== a.publicKeyHex) W(`agent ${a.agentId} key changed`);
      if (o.revoked && !a.revoked) W(`agent ${a.agentId} un-revoked`);
      if (!o.revoked && a.revoked) N(`agent ${a.agentId} revoked`);
    }
  }
  for (const a of oldDoc.agents) if (!newDoc.agents.some((x) => x.agentId === a.agentId)) N(`agent removed: ${a.agentId}`);

  const oldIssuers = new Map(oldDoc.evidenceIssuers.map((a) => [a.name, a]));
  for (const a of newDoc.evidenceIssuers) {
    const o = oldIssuers.get(a.name);
    if (!o) W(`evidence issuer added: ${a.name}`);
    else {
      if (o.publicKeyHex !== a.publicKeyHex) W(`evidence issuer ${a.name} key changed`);
      if (a.kinds.some((k) => !o.kinds.includes(k)) || o.kinds.some((k) => !a.kinds.includes(k)))
        W(`evidence issuer ${a.name} kinds changed (governance)`);
      if (o.revoked && !a.revoked) W(`evidence issuer ${a.name} un-revoked`);
      if (!o.revoked && a.revoked) W(`evidence issuer ${a.name} revoked (governance change)`);
    }
  }

  for (const a of oldDoc.evidenceIssuers)
    if (!newDoc.evidenceIssuers.some((x) => x.name === a.name)) W(`evidence issuer removed: ${a.name} (governance change)`);
  const oldForbids = new Map(oldDoc.forbids.map((f) => [f.id, f]));
  for (const f of oldDoc.forbids) {
    const n = newDoc.forbids.find((x) => x.id === f.id);
    if (!n) W(`forbid removed: ${f.id}`);
    else if (hashJson(n) !== hashJson(f)) W(`forbid changed: ${f.id} (treated as widening)`);
  }
  for (const f of newDoc.forbids) if (!oldForbids.has(f.id)) N(`forbid added: ${f.id}`);

  const oldTools = new Map(oldDoc.toolRegistry.map((t) => [t.tool, t]));
  for (const t of newDoc.toolRegistry) {
    const o = oldTools.get(t.tool);
    if (!o) { W(`tool registered: ${t.tool}`); continue; }
    if (o.action !== t.action) W(`tool ${t.tool}: action changed`);
    if (t.effects.some((e) => !o.effects.includes(e)) || o.effects.some((e) => !t.effects.includes(e)))
      W(`tool ${t.tool}: effect set changed (${o.effects.join("+")} -> ${t.effects.join("+")}); removing a declared effect downgrades classification and is widening`);
    if (t.allowedArgs.some((a) => !o.allowedArgs.includes(a))) W(`tool ${t.tool}: allowedArgs widened`);
    if (o.allowedArgs.some((a) => !t.allowedArgs.includes(a))) W(`tool ${t.tool}: allowedArgs removed (arg schema governance change)`);
    for (const f of ["amountArg","recipientArg","mintArg"] as const)
      if (o[f] !== t[f]) W(`tool ${t.tool}: ${f} binding changed, added, or dropped (${o[f] ?? "none"} -> ${t[f] ?? "none"})`);
    if (!o.irreversibleOnPerson && t.irreversibleOnPerson) N(`tool ${t.tool}: marked irreversibleOnPerson`);
    if (o.irreversibleOnPerson && !t.irreversibleOnPerson) W(`tool ${t.tool}: irreversibleOnPerson cleared`);
  }
  for (const t of oldDoc.toolRegistry) if (!newDoc.toolRegistry.some((x) => x.tool === t.tool)) W(`tool removed: ${t.tool} (registry governance change)`);

  const oldRules = new Map(oldDoc.rules.map((r) => [r.action, r]));
  for (const r of newDoc.rules) {
    const o = oldRules.get(r.action);
    if (!o) { W(`rule added: ${r.action}`); continue; }
    if (r.effects.some((e) => !o.effects.includes(e)) || o.effects.some((e) => !r.effects.includes(e)))
      W(`rule ${r.action}: effect set changed (${o.effects.join("+")} -> ${r.effects.join("+")}); removing a declared effect downgrades classification and is widening`);
    if (r.autoTierCeiling > o.autoTierCeiling) W(`rule ${r.action}: autoTierCeiling raised`);
    for (const field of ["maxAmount","askFirstAbove","periodLimit"] as const) {
      const a = amt(o[field]), b = amt(r[field]);
      if (a !== null && (b === null || b > a)) W(`rule ${r.action}: ${field} raised or dropped`);
      else if (a !== null && b !== null && b < a) N(`rule ${r.action}: ${field} lowered`);
      else if (a === null && b !== null) N(`rule ${r.action}: ${field} bound added`);
    }
    if (listWidened(o.allowedRecipients, r.allowedRecipients)) W(`rule ${r.action}: allowedRecipients widened`);
    if (listWidened(o.allowedTools, r.allowedTools)) W(`rule ${r.action}: allowedTools widened`);
    if (listWidened(o.allowedMints, r.allowedMints)) W(`rule ${r.action}: allowedMints widened`);
    if (o.periodSeconds !== undefined && (r.periodSeconds === undefined || r.periodSeconds < o.periodSeconds))
      W(`rule ${r.action}: period window shortened or dropped (limit refills faster)`);
    if (o.maxCallsPerPeriod !== undefined && (r.maxCallsPerPeriod === undefined || r.maxCallsPerPeriod > o.maxCallsPerPeriod))
      W(`rule ${r.action}: maxCallsPerPeriod raised or dropped`);
  }
  for (const r of oldDoc.rules) if (!newDoc.rules.some((x) => x.action === r.action)) W(`rule removed: ${r.action} (classification governance change)`);
  const oldMints = new Map((oldDoc.mints ?? []).map((m) => [m.mint, m]));
  for (const m of newDoc.mints ?? []) {
    const o = oldMints.get(m.mint);
    if (!o) W(`mint registered: ${m.mint} (human-unit label governance)`);
    else if (o.label !== m.label || o.decimals !== m.decimals)
      W(`mint ${m.mint}: label/decimals changed (${o.label}/${o.decimals} -> ${m.label}/${m.decimals}); approver human-unit display changes`);
  }
  for (const m of oldDoc.mints ?? [])
    if (!(newDoc.mints ?? []).some((x) => x.mint === m.mint)) W(`mint registration removed: ${m.mint}`);
  return { widening, narrowing };
}

export interface WideningAckDoc {
  v: 1; issuer: string; oldPolicyHash: string; newPolicyHash: string;
  wideningHash: string; issuedAt: number;
}
export function compilePolicyUpdate(
  previous: CompiledPolicy, signedNext: Signed<PolicyDoc>,
  trustedIssuers: { get(k: string): string | undefined }, wideningAck?: Signed<WideningAckDoc>
): { policy: CompiledPolicy; diff: PolicyDiff } {
  const next = compilePolicy(signedNext, trustedIssuers);
  if (next.doc.supersedesHash === undefined) bad("successor must name supersedesHash (fork successors refused)");
  if (next.doc.supersedesHash !== previous.policyHash) bad("successor supersedesHash does not name the previous policy");
  if (next.doc.version <= previous.doc.version) bad("successor version must increase monotonically");
  if (next.doc.issuedAt < previous.doc.issuedAt) bad("successor issuedAt backdating refused (monotonic issuedAt)");
  const diff = diffPolicy(previous.doc, next.doc);
  if (diff.widening.length > 0) {
    if (!wideningAck) bad(`policy update widens authority without signed acknowledgement: ${diff.widening.join("; ")}`);
    let ackEnv: Signed<WideningAckDoc>;
    try { ackEnv = snapshotFreeze(wideningAck); } catch { bad("widening ack malformed"); }
    const envProblem = signedEnvelopeProblem(ackEnv!, DOMAINS.wideningAck, "widening ack");
    if (envProblem) bad(envProblem);
    const ack = ackEnv!.doc;
    strict(ack, ["v","issuer","oldPolicyHash","newPolicyHash","wideningHash","issuedAt"], "widening ack doc");
    if (ack.v !== 1) bad("widening ack version must be 1");
    if (ack.issuer !== next.doc.issuer) bad("widening ack issuer mismatch");
    if (ack.oldPolicyHash !== previous.policyHash) bad("widening ack does not name previous policy hash");
    if (ack.newPolicyHash !== next.policyHash) bad("widening ack does not name new policy hash");
    if (ack.wideningHash !== hashJson([...diff.widening].sort())) bad("widening ack does not name the exact widening list");
    if (!Number.isSafeInteger(ack.issuedAt) ||
        ack.issuedAt < previous.doc.issuedAt ||
        ack.issuedAt > next.doc.issuedAt + next.doc.approvalMaxAgeMs ||
        next.doc.issuedAt - ack.issuedAt > next.doc.approvalMaxAgeMs)
      bad("widening ack is stale or future-dated relative to the successor policy");
    if (ackEnv!.signer !== ack.issuer) bad("widening ack signer label does not match issuer");
    if (ackEnv!.publicKeyHex !== next.issuerPublicKeyHex ||
        !verifyDoc(next.issuerPublicKeyHex, DOMAINS.wideningAck, ack, ackEnv!.signatureHex))
      bad("widening ack signature does not verify for the issuer");
  }
  return { policy: next, diff };
}
