import { hashJson, plainArrayValues, PLAIN_ARRAY_INTAKE_MAX, PLAIN_ARRAY_LOG_MAX, isCleanString, isHex64, isHex128, snapshotFreeze, strictKeys } from "./canonical.ts";
import { DOMAINS, signDoc, verifyDoc, type KeyPair } from "./keys.ts";
import type { CompiledPolicy, EvidenceKind } from "./policy.ts";
import { receiptLeaf, validateNeuronReceipt, type NeuronReceipt } from "./neuron.ts";

/** Signed evidence commitments, Round 2. Name-only approvedBy proves
 * nothing: every commitment presented at any tier must carry a signature by
 * a policy evidence issuer (for that kind) or, for memory, by the named
 * approver's own key, over kind/hash/source/window/approvedBy/status. */
export interface EvidenceCommitment {
  kind: EvidenceKind; hash: string; source: string;
  issuedAt: number; expiresAt: number;
  approvedBy?: string; supersededBy?: string; tombstoned?: boolean;
  signer: string; signerPublicKeyHex: string; signatureHex: string;
}
export type UnsignedEvidence = Omit<EvidenceCommitment, "signer" | "signerPublicKeyHex" | "signatureHex">;
const EVIDENCE_KEYS = ["kind","hash","source","issuedAt","expiresAt","approvedBy","supersededBy",
  "tombstoned","signer","signerPublicKeyHex","signatureHex"];

export function signEvidence(key: KeyPair, signerName: string, doc: UnsignedEvidence): EvidenceCommitment {
  const base = snapshotFreeze(doc);
  return { ...base, signer: signerName, signerPublicKeyHex: key.publicKeyHex,
    signatureHex: signDoc(key, DOMAINS.evidence, base) };
}
export function evidenceFromNeuronReceipt(receipt: NeuronReceipt, expiresAt: number,
  signerKey: KeyPair, signerName: string, source = "synthetic-neuron-receipt"): EvidenceCommitment {
  const problem = validateNeuronReceipt(receipt);
  if (problem) throw new Error(`evidenceFromNeuronReceipt: ${problem}`);
  return signEvidence(signerKey, signerName, {
    kind: receipt.kind, hash: receiptLeaf(receipt).toString("hex"), source,
    issuedAt: receipt.completedAt, expiresAt,
  });
}
/** Full-commitment hash set: metadata swaps change the binding. */
export const evidenceHashOf = (evidence: EvidenceCommitment[] = []): string =>
  hashJson(plainArrayValues(evidence, "evidence", PLAIN_ARRAY_INTAKE_MAX).map((e) => hashJson(e)).sort());

export type EvidenceVerdict =
  | { status: "ok" }
  | { status: "malformed"; reason: string }
  | { status: "unsigned"; reason: string }
  | { status: "disputed"; reason: string }
  | { status: "stale"; reason: string };

export function checkEvidence(ev: EvidenceCommitment, policy: CompiledPolicy,
  tier: 0 | 1 | 2 | 3, now: number,
  opts: { runtimeRevokedApprovers?: readonly string[] } = {}): EvidenceVerdict {
  // Verdict API: hostile evidence/opts/policy shapes return malformed,
  // never throw (v0.7.5 reverse audit, adjacent-throw pass).
  try { return checkEvidenceInner(ev, policy, tier, now, opts); }
  catch { return { status: "malformed", reason: "evidence commitment is not plain data (strict schema)" }; }
}
function checkEvidenceInner(ev: EvidenceCommitment, policy: CompiledPolicy,
  tier: 0 | 1 | 2 | 3, now: number,
  opts: { runtimeRevokedApprovers?: readonly string[] }): EvidenceVerdict {
  if (!Number.isSafeInteger(now) || now < 0 || ![0,1,2,3].includes(tier))
    return { status: "malformed", reason: "evidence verification time/tier malformed" };
  const strict = strictKeys(ev, EVIDENCE_KEYS, "evidence commitment");
  if (strict) return { status: "malformed", reason: strict };
  if (!["model","tool","payment","memory","data"].includes(ev.kind))
    return { status: "malformed", reason: `unknown evidence kind ${typeof ev.kind === "string" ? ev.kind : "?"}` };
  if (!isHex64(ev.hash)) return { status: "malformed", reason: `${ev.kind} evidence hash must be hex64` };
  if (!isCleanString(ev.source)) return { status: "malformed", reason: `${ev.kind} evidence source missing/unclean` };
  if (!Number.isSafeInteger(ev.issuedAt) || !Number.isSafeInteger(ev.expiresAt) || !(ev.expiresAt > ev.issuedAt))
    return { status: "malformed", reason: `${ev.kind} evidence validity window malformed` };
  if (ev.supersededBy !== undefined && !isHex64(ev.supersededBy))
    return { status: "malformed", reason: `${ev.kind} evidence supersededBy must be hex64` };
  if (ev.tombstoned !== undefined && typeof ev.tombstoned !== "boolean")
    return { status: "malformed", reason: `${ev.kind} evidence tombstoned must be boolean` };
  // Signature: evidence issuer for the kind, or named approver for memory.
  if (!isCleanString(ev.signer) || !isHex64(ev.signerPublicKeyHex) || !isHex128(ev.signatureHex))
    return { status: "unsigned", reason: `${ev.kind} evidence is unsigned; name-only provenance proves nothing` };
  const { signer, signerPublicKeyHex, signatureHex, ...base } = ev;
  void signer;
  let authorizedKey: string | undefined;
  const issuer = policy.evidenceIssuersByName.get(ev.signer);
  if (issuer && !issuer.revoked && issuer.kinds.includes(ev.kind)) authorizedKey = issuer.publicKeyHex;
  if (ev.kind === "memory" && ev.approvedBy !== undefined) {
    const approver = policy.approversByName.get(ev.approvedBy);
    if (approver && !approver.revoked && ev.signer === ev.approvedBy) authorizedKey = approver.publicKeyHex;
  }
  if (!authorizedKey || signerPublicKeyHex !== authorizedKey ||
      !verifyDoc(authorizedKey, DOMAINS.evidence, base, signatureHex))
    return { status: "unsigned", reason: `${ev.kind} evidence signature does not verify for a policy evidence issuer${ev.kind === "memory" ? " or the named approver" : ""}` };
  if (ev.kind === "memory") {
    if (!ev.approvedBy || !policy.approversByName.has(ev.approvedBy) || policy.approversByName.get(ev.approvedBy)!.revoked)
      return { status: "stale", reason: "memory evidence lacks approval by a named non-revoked policy approver" };
    let runtimeRevoked: unknown[] = [];
    try { runtimeRevoked = plainArrayValues(opts.runtimeRevokedApprovers ?? [], "runtimeRevokedApprovers", PLAIN_ARRAY_LOG_MAX); }
    catch { return { status: "malformed", reason: "runtimeRevokedApprovers must be a plain list" }; }
    if (runtimeRevoked.includes(ev.approvedBy))
      return { status: "unsigned", reason: `memory evidence approver ${ev.approvedBy} is runtime-revoked; revoked approver evidence is invalid` };
    if (ev.signer !== ev.approvedBy)
      return { status: "unsigned", reason: "memory evidence must be signed by the named approver personally (evidence issuers cannot sign memory)" };
  }
  if (ev.tombstoned) return { status: "disputed", reason: `${ev.kind} evidence is tombstoned (retracted)` };
  if (ev.supersededBy !== undefined) return { status: "disputed", reason: `${ev.kind} evidence superseded by a newer record` };
  if (ev.issuedAt > now) return { status: "stale", reason: `${ev.kind} evidence is future-dated` };
  if (now > ev.expiresAt) return { status: "stale", reason: `${ev.kind} evidence validity window has expired` };
  if (tier >= 2) {
    const maxAge = tier === 3 ? policy.doc.evidence.tier3MaxAgeMs : policy.doc.evidence.tier2MaxAgeMs;
    if (now - ev.issuedAt > maxAge)
      return { status: "stale", reason: `${ev.kind} evidence age ${now - ev.issuedAt}ms exceeds Tier ${tier} max ${maxAge}ms` };
  }
  return { status: "ok" };
}
