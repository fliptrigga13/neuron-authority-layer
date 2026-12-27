import { createHash } from "node:crypto";
import { canonicalJson, isCleanString, plainArrayValues, PLAIN_ARRAY_LOG_MAX, isHex64, parseAmount, sha256, snapshotFreeze, strictKeys } from "./canonical.ts";
import { DOMAINS, verifyDoc } from "./keys.ts";
import type { Signed } from "./keys.ts";
import type { CapabilityDoc } from "./capability.ts";
import type { EvidenceCommitment } from "./evidence.ts";
import type { ActionCertificate, AdminDoc, ApprovalTokenDoc, PresenterProofDoc, Proposal } from "./gate.ts";
import type { EffectClass } from "./policy.ts";

/** Neuron receipt adapter (synthetic shape only; no Neuron integration,
 * no byte-compatibility proven) + hash-only signed approval receipt v3.
 * Receipts are signed by the checker key (verifier pins the checker public
 * key out-of-band). Tampering any field breaks the signature. */
export interface ReceiptBase { v: 1; agentId: string; callId: string; startedAt: number; completedAt: number; }
export interface ModelCallReceipt extends ReceiptBase {
  kind: "model"; provider: string; model: string; requestHash: string; outputHash: string;
  usage?: { input: number; output: number; cacheRead?: number; cacheWrite?: number }; stopReason?: string;
}
export interface ToolCallReceipt extends ReceiptBase {
  kind: "tool"; tool: string; argsHash: string; resultHash: string; ok: boolean;
  payment?: { amount: string; mint: string; destination: string };
}
export interface PaymentReceipt extends ReceiptBase {
  kind: "payment"; tool: string; argsHash: string; amount: string; mint: string; destination: string;
}
export type NeuronReceipt = ModelCallReceipt | ToolCallReceipt | PaymentReceipt;

/** Hash-only approval receipt v3 (RA pass1 P0 receipt privacy). The
 * default receipt embeds hashes/commitments ONLY: no plaintext proposal,
 * args, recipient, amount, mint, capability chain, approval token,
 * certificate, evidence, or presenter proof. Plaintext lives only in an
 * explicitly opted-in audit bundle / disclosed payload (see verify.ts),
 * which carries a plaintext warning. Tradeoff, plain: a hash-only log
 * verifies signatures, chain/pin, state-commitment continuity, and
 * burn/replay commitments; it cannot recheck caps, allowlists, forbids,
 * token/capability bindings, or tier derivation. That second line needs
 * the disclosed payload per decision. Amount/recipient/mint/spend/burn
 * commitments are SALTED with a per-policy secret held by the checker
 * (derived from checker private key + policy hash), disclosed only in
 * an opted-in audit payload/bundle: a receipt alone does not
 * dictionary-reveal those values; a salt holder can, by design of
 * disclosure. Metadata still visible:
 * agent/call/tool/action/effect, verdict/tier/reason, approver name,
 * timestamps, paused/revoked snapshot. */
export interface ApprovalReceipt {
  v: 3; kind: "approval";
  /** "signed" only when a checker signature is actually present;
   * "unsigned-test" only from the TEST_ONLY unsigned replay gate;
   * "unsigned-halt" for a synthetic halt receipt that could not be
   * signed (checker key invalid / refusal rate limit) and was NOT
   * committed to the log. Verifiers reject unsigned-test by default
   * and unsigned-halt always: neither is evidence. */
  receiptMark: "signed" | "unsigned-test" | "unsigned-halt";
  agentId: string; callId: string; startedAt: number; completedAt: number;
  tool: string; action: string; effect: string; effectiveEffects: EffectClass[];
  verdict: "allow" | "refuse" | "escalate" | "halt_unknown";
  tier: 0 | 1 | 2 | 3 | 4; reason: string; reasonCode: string;
  payloadHash: string; argsHash: string; policyHash: string;
  /** Hash of the full presentation {capabilityChain, approvalToken,
   * certificate, evidence, presenterProof} with nulls for absent docs. */
  presentationHash: string;
  capabilityHash?: string; certificateHash?: string;
  evidenceHashes: string[]; allowanceHash: string;
  approver?: string;
  /** Burn commitments, present only when that nonce/call actually burned
   * on this allow. Hashes of the single-use keys, never the nonces. */
  approvalNonceHash?: string; certNonceHash?: string;
  presenterNonceHash?: string; callHash?: string;
  /** Commitment to the spend event appended on allow. */
  spendCommitment?: string;
  recipientHash?: string; amountHash?: string; mintHash?: string;
  /** Hash of the human-readable approval rendering the approver signed
   * (WYSIWYS), Tier >= 2 allows only. */
  approvalRenderingHash?: string;
  modelOutputHash?: string;
  /** Commitments pruned from tracked state since the previous receipt
   * (safe-retention pruning, signalled so verifiers stay in sync). */
  prunedBurnHashes?: string[]; prunedSpendCommitments?: string[];
  /** Issuer clock-recovery admin doc applied since the previous receipt.
   * Governance metadata only (issuer, target, nonce, window); embedded so
   * a verifier can check the one permitted backwards timestamp step. */
  clockRecovery?: Signed<AdminDoc>;
  stateSnapshot: { paused: boolean; revokedCaps: string[]; revokedApprovers: string[] };
  stateHash: string;
  checkerPublicKeyHex: string; signatureHex: string;
  prevReceiptHash: string;
}
export const APPROVAL_RECEIPT_KEYS = ["v","kind","receiptMark","agentId","callId","startedAt","completedAt","tool","action",
  "effect","effectiveEffects","verdict","tier","reason","reasonCode","payloadHash","argsHash","policyHash",
  "presentationHash","capabilityHash","certificateHash","evidenceHashes","allowanceHash","approver",
  "approvalNonceHash","certNonceHash","presenterNonceHash","callHash","spendCommitment",
  "recipientHash","amountHash","mintHash","approvalRenderingHash","modelOutputHash",
  "prunedBurnHashes","prunedSpendCommitments","clockRecovery",
  "stateSnapshot","stateHash","checkerPublicKeyHex","signatureHex","prevReceiptHash"] as const;
/** Plaintext audit payload for one decision. NEVER part of the default
 * receipt/log. Only constructed for an explicitly opted-in audit bundle
 * or disclosed-log verification, with the warning below attached. */
export interface AuditPayload {
  /** Per-policy commitment salt, disclosed ONLY inside this opted-in
   * audit payload/bundle. Receipt commitments are salted with it, so a
   * receipt alone does not dictionary-reveal amount/recipient/spend. */
  commitmentSalt?: string;
  proposal: Proposal;
  capabilityChain?: Signed<CapabilityDoc>[];
  approvalToken?: Signed<ApprovalTokenDoc>;
  certificate?: ActionCertificate;
  evidence?: EvidenceCommitment[];
  presenterProof?: Signed<PresenterProofDoc>;
}
export const PLAINTEXT_AUDIT_WARNING =
  "WARNING: this audit bundle contains plaintext proposal, args, recipient, amount, and presentation documents. " +
  "Handle as sensitive personal/financial data; do not share, publish, or anchor it. The default hash-only receipt log is the shareable record.";
export type AnyReceipt = NeuronReceipt | ApprovalReceipt;

export function receiptSignatureValid(r: ApprovalReceipt, pinnedCheckerPublicKeyHex: string): boolean {
  try {
    if (!r || r.checkerPublicKeyHex !== pinnedCheckerPublicKeyHex) return false;
    const { signatureHex, ...unsigned } = r;
    return verifyDoc(pinnedCheckerPublicKeyHex, DOMAINS.receipt, unsigned, signatureHex);
  } catch { return false; }
}

export function validateNeuronReceipt(r: unknown): string | null {
  if (!r || typeof r !== "object" || Array.isArray(r)) return "receipt is not an object";
  // Snapshot first: reading fields off the raw object runs getters and
  // proxy traps before strictKeys can refuse them (v0.7.5 RA).
  let x: Record<string, unknown>;
  try { x = snapshotFreeze(r) as Record<string, unknown>; }
  catch { return "receipt is not plain data (strict schema)"; }
  if (x.v !== 1) return "receipt v must be 1";
  if (!isCleanString(x.agentId)) return "receipt agentId missing/unclean";
  if (!isCleanString(x.callId)) return "receipt callId missing/unclean";
  if (!Number.isSafeInteger(x.startedAt) || !Number.isSafeInteger(x.completedAt)) return "receipt timestamps missing";
  if ((x.completedAt as number) < (x.startedAt as number)) return "receipt completed before it started";
  const base = ["v","kind","agentId","callId","startedAt","completedAt"];
  if (x.kind === "model") {
    const s = strictKeys(x, [...base,"provider","model","requestHash","outputHash","usage","stopReason"], "model receipt");
    if (s) return s;
    if (!isCleanString(x.provider) || !isCleanString(x.model)) return "model receipt provider/model missing";
    if (!isHex64(x.requestHash) || !isHex64(x.outputHash)) return "model receipt hashes must be hex64";
    if (x.usage !== undefined) {
      const u = x.usage as Record<string, unknown>;
      const us = strictKeys(u, ["input","output","cacheRead","cacheWrite"], "model receipt usage");
      if (us) return us;
      for (const k of Object.keys(u)) if (!Number.isSafeInteger(u[k]) || (u[k] as number) < 0) return "model receipt usage must be non-negative integers";
    }
    if (x.stopReason !== undefined && typeof x.stopReason !== "string") return "model receipt stopReason must be string";
    return null;
  }
  if (x.kind === "tool") {
    const s = strictKeys(x, [...base,"tool","argsHash","resultHash","ok","payment"], "tool receipt");
    if (s) return s;
    if (!isCleanString(x.tool)) return "tool receipt tool missing";
    if (!isHex64(x.argsHash) || !isHex64(x.resultHash)) return "tool receipt hashes must be hex64";
    if (typeof x.ok !== "boolean") return "tool receipt ok must be boolean";
    if (x.payment !== undefined) {
      const p = x.payment as Record<string, unknown>;
      const ps = strictKeys(p, ["amount","mint","destination"], "tool receipt payment");
      if (ps) return ps;
      if (parseAmount(p.amount) === null || !isCleanString(p.mint) || !isCleanString(p.destination))
        return "tool receipt payment malformed";
    }
    return null;
  }
  if (x.kind === "payment") {
    const s = strictKeys(x, [...base,"tool","argsHash","amount","mint","destination"], "payment receipt");
    if (s) return s;
    if (!isCleanString(x.tool)) return "payment receipt tool missing";
    if (!isHex64(x.argsHash)) return "payment receipt argsHash must be hex64";
    if (parseAmount(x.amount) === null) return "payment receipt amount malformed";
    if (!isCleanString(x.mint)) return "payment receipt mint missing";
    if (!isCleanString(x.destination)) return "payment receipt destination missing";
    return null;
  }
  return `unknown receipt kind: ${String(x.kind)}`;
}

export const receiptLeaf = (receipt: AnyReceipt): Buffer =>
  sha256(Buffer.from([0x00]), Buffer.from(canonicalJson(receipt), "utf8"));
export const hashNode = (left: Buffer, right: Buffer): Buffer => sha256(Buffer.from([0x01]), left, right);
export function merkleLevels(leaves: Buffer[]): Buffer[][] {
  if (leaves.length === 0) throw new Error("merkleLevels: no leaves");
  const levels: Buffer[][] = [leaves];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1]; const next: Buffer[] = [];
    for (let i = 0; i < prev.length; i += 2)
      next.push(i + 1 < prev.length ? hashNode(prev[i], prev[i + 1]) : prev[i]);
    levels.push(next);
  }
  return levels;
}
export const merkleRoot = (leaves: Buffer[]): Buffer => {
  const levels = merkleLevels(leaves); return levels[levels.length - 1][0];
};
export function merkleProof(leaves: Buffer[], index: number): Buffer[] {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new Error("merkleProof: index out of range");
  const proof: Buffer[] = []; let i = index;
  for (const level of merkleLevels(leaves).slice(0, -1)) {
    const sibling = i ^ 1;
    if (sibling < level.length) proof.push(level[sibling]);
    i = Math.floor(i / 2);
  }
  return proof;
}
export function verifyMerkleProof(leaf: Buffer, index: number, leafCount: number, proof: Buffer[], root: Buffer): boolean {
  if (!Buffer.isBuffer(leaf) || !Buffer.isBuffer(root) || !Array.isArray(proof) ||
      !proof.every((x) => Buffer.isBuffer(x))) return false;
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(leafCount)) return false;
  if (leafCount <= 0 || index < 0 || index >= leafCount || proof.length > 32) return false;
  let node = leaf; let used = 0; let count = leafCount; let idx = index;
  while (count > 1) {
    if (idx % 2 === 1) { if (used >= proof.length) return false; node = hashNode(proof[used++], node); }
    else if (idx + 1 < count) { if (used >= proof.length) return false; node = hashNode(node, proof[used++]); }
    idx = Math.floor(idx / 2); count = Math.ceil(count / 2);
  }
  return used === proof.length && node.equals(root);
}
export interface BatchHeader { root: Buffer; leafCount: number; firstAt: number; lastAt: number; dataHash: Buffer; }
const CHAIN_DOMAIN = Buffer.from("neuron-receipts-chain-v1");
export function nextChain(prev: Buffer, batchIndex: number | bigint, b: BatchHeader): Buffer {
  // Pin every field width/grammar (v0.7.7 RA): unvalidated leafCount
  // coerced (NaN=0, 1.9=1) and unpinned buffer lengths allowed a
  // byte-shift collision between prev and dataHash.
  if (!Buffer.isBuffer(prev) || prev.length !== 32 ||
      !Buffer.isBuffer(b?.root) || b.root.length !== 32 ||
      !Buffer.isBuffer(b?.dataHash) || b.dataHash.length !== 32)
    throw new Error("nextChain: prev/root/dataHash must be 32-byte buffers");
  if (!Number.isSafeInteger(b.leafCount) || b.leafCount < 0 || b.leafCount > 0xffffffff ||
      !Number.isSafeInteger(b.firstAt) || b.firstAt < 0 ||
      !Number.isSafeInteger(b.lastAt) || b.lastAt < b.firstAt)
    throw new Error("nextChain: batch header fields malformed");
  if (typeof batchIndex === "number" &&
      (!Number.isSafeInteger(batchIndex) || batchIndex < 0))
    throw new Error("nextChain: batchIndex malformed");
  if (typeof batchIndex === "bigint" && batchIndex < 0n)
    throw new Error("nextChain: batchIndex malformed");
  const index = Buffer.alloc(8); index.writeBigUInt64LE(BigInt(batchIndex));
  const count = Buffer.alloc(4); count.writeUInt32LE(b.leafCount);
  const first = Buffer.alloc(8); first.writeBigInt64LE(BigInt(b.firstAt));
  const last = Buffer.alloc(8); last.writeBigInt64LE(BigInt(b.lastAt));
  return sha256(CHAIN_DOMAIN, prev, index, b.root, count, first, last, b.dataHash);
}
export interface Batch extends BatchHeader { receipts: AnyReceipt[]; leaves: Buffer[]; file: string; }
export function buildBatch(receiptsIn: AnyReceipt[]): Batch {
  const receipts = plainArrayValues(receiptsIn, "buildBatch receipts", PLAIN_ARRAY_LOG_MAX) as AnyReceipt[];
  if (receipts.length === 0) throw new Error("buildBatch: no receipts");
  // Validate timestamps before hashing (v0.7.7: NaN startedAt left
  // firstMs at Infinity on unvalidated receipts).
  let firstMs = Infinity, lastMs = -Infinity;
  for (const rIn of receipts) {
    // Snapshot first: getters/accessors refused, never invoked; null
    // and class instances get a named refusal, not a raw TypeError.
    const r = snapshotFreeze(rIn) as AnyReceipt;
    if (!Number.isSafeInteger(r.startedAt) || !Number.isSafeInteger(r.completedAt) ||
        Object.is(r.startedAt, -0) || Object.is(r.completedAt, -0) ||
        r.startedAt < 0 || r.completedAt < r.startedAt)
      throw new Error("buildBatch: receipt timestamps must be non-negative safe integers, completedAt >= startedAt");
    if (r.startedAt < firstMs) firstMs = r.startedAt;
    if (r.completedAt > lastMs) lastMs = r.completedAt;
  }
  const leaves = receipts.map(receiptLeaf); const file = JSON.stringify(receipts);
  const dh = createHash("sha256"); for (const leaf of leaves) dh.update(leaf);
  return { receipts, leaves, file, root: merkleRoot(leaves), leafCount: leaves.length,
    firstAt: Math.floor(firstMs / 1000), lastAt: Math.floor(lastMs / 1000),
    dataHash: dh.digest() };
}
export interface ReceiptProof { receipt: AnyReceipt; batchIndex: number; leafIndex: number; leafCount: number; proof: Buffer[]; root: Buffer; }
export function proveReceipt(batch: Batch, batchIndex: number, leafIndex: number): ReceiptProof {
  if (!Number.isSafeInteger(batchIndex) || batchIndex < 0)
    throw new Error("proveReceipt: batchIndex must be a non-negative safe integer");
  return { receipt: batch.receipts[leafIndex], batchIndex, leafIndex, leafCount: batch.leafCount,
    proof: merkleProof(batch.leaves, leafIndex), root: batch.root };
}
export const checkReceiptProof = (p: ReceiptProof): boolean => {
  try {
    if (!Number.isSafeInteger(p.batchIndex) || p.batchIndex < 0) return false;
    return verifyMerkleProof(receiptLeaf(p.receipt), p.leafIndex, p.leafCount, p.proof, p.root); }
  catch { return false; }
};
export interface HeadPin { leafCount: number; headHash: string; merkleRoot: string; dataHash: string; }
export function makeHeadPin(receiptsIn: AnyReceipt[]): HeadPin {
  const receipts = plainArrayValues(receiptsIn, "makeHeadPin receipts", PLAIN_ARRAY_LOG_MAX) as AnyReceipt[];
  if (receipts.length === 0) {
    const z = "0".repeat(64);
    return { leafCount: 0, headHash: z, merkleRoot: z, dataHash: sha256().toString("hex") };
  }
  const batch = buildBatch(receipts);
  return { leafCount: receipts.length, headHash: batch.leaves[batch.leaves.length - 1].toString("hex"),
    merkleRoot: batch.root.toString("hex"), dataHash: batch.dataHash.toString("hex") };
}
