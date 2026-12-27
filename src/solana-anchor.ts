import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { errorText, hashJson, isHex64, snapshotFreeze, strictKeys } from "./canonical.ts";
import { keyMaterialProblem, signedEnvelopeProblem, verifyDoc, type KeyPair, type Signed } from "./keys.ts";
import { AUTO_DOMAINS, type AnchorDoc } from "./autonomous.ts";

/** Solana DEVNET receipt anchoring (v0.8.0-devnet-yard).
 *
 * What this is: publish the hash of a signed AnchorDoc pin (plus its
 * policy/envelope/count/head bindings) as a Memo-program instruction
 * on Solana devnet, and verify it back from RPC. An outside witness
 * can then prove the pin existed by that slot and that a presented
 * receipt log truncating/forking below the pinned head contradicts a
 * public timestamp — the outside-head pin verifyAnchorPin always
 * wanted. Hash-and-counters: no receipt payload, no args, no personal data
 * goes on chain.
 *
 * Hard fences, enforced in code, not just docs:
 * - Cluster is pinned to devnet on the default path: the RPC URL
 *   must be exactly the public devnet endpoint (mainnet refused
 *   before any request) and the endpoint genesis hash is checked
 *   against devnet before signing/verifying. An injected fetchFn
 *   is caller-trusted transport and can route bytes anywhere;
 *   buildMemoTransaction itself is cluster-agnostic (a signature
 *   over a mainnet blockhash would be mainnet-valid), so never
 *   feed it a non-devnet blockhash or an untrusted transport.
 * - Payer key is a yard KeyPair (testOnly). Use an ephemeral devnet
 *   keypair funded by faucet airdrop only. Never import a real
 *   wallet key here; this code has no custody story.
 * - No auto-airdrop: the public devnet RPC faucet closed in
 *   Dec 2026 (requestAirdrop returns HTTP 410). Fund the ephemeral
 *   payer once at https://faucet.solana.com (devnet); anchoring
 *   refuses with that instruction when balance cannot cover the fee.
 * - Anchoring proves existence-by-slot of the pin hash. It does NOT
 *   prove receipts are true, actions happened, or the checker is
 *   correct; verifyAnchorPin + receipt signatures still do that.
 * - No Neuron affiliation/integration claim. Devnet is a test
 *   cluster: data can be reset, no economic security is claimed.
 */
export const SOLANA_DEVNET_RPC = "https://api.devnet.solana.com" as const;
export const MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr" as const;
export const ANCHOR_MEMO_PREFIX = "neuron-authority-anchor/v1" as const;
export const SOLANA_DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG" as const;
const MEMO_FEE_LAMPORTS = 5_000;
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export class SolanaAnchorError extends Error {}

/* ---------------- base58 (strict, bounded) ---------------- */
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_INDEX = new Map([...B58].map((c, i) => [c, i]));
export function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) { digits.push(carry % 58); carry = (carry / 58) | 0; }
  }
  return "1".repeat(zeros) + digits.reverse().map((d) => B58[d]).join("");
}
export function base58Decode(text: unknown, expectedBytes?: number): Buffer | null {
  try {
    if (typeof text !== "string" || text.length === 0 || text.length > 1024) return null;
    let zeros = 0;
    while (zeros < text.length && text[zeros] === "1") zeros++;
    const bytes: number[] = [];
    for (let i = zeros; i < text.length; i++) {
      const v = B58_INDEX.get(text[i]);
      if (v === undefined) return null;
      let carry = v;
      for (let j = 0; j < bytes.length; j++) {
        carry += bytes[j] * 58;
        bytes[j] = carry & 0xff;
        carry >>= 8;
      }
      while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
    }
    const out = Buffer.concat([Buffer.alloc(zeros), Buffer.from(bytes.reverse())]);
    if (expectedBytes !== undefined && out.length !== expectedBytes) return null;
    // Canonical form only: re-encoding must round-trip (kills padded
    // aliases of the same key/signature).
    if (base58Encode(out) !== text) return null;
    return out;
  } catch { return null; }
}
export const solanaAddressOf = (publicKeyHex: string): string => {
  if (!isHex64(publicKeyHex)) throw new SolanaAnchorError("publicKeyHex must be hex64");
  return base58Encode(Buffer.from(publicKeyHex, "hex"));
};

/* ---------------- memo payload ---------------- */
export interface AnchorMemoFields {
  pinHash: string; policyHash: string; envelopeHash: string;
  receiptCount: number; headHash: string; anchorSeq: number;
}
/** Validate a signed anchor pin and derive its on-chain memo.
 * Refuses (throws SolanaAnchorError) unless the envelope is strict,
 * the signature verifies for the EXPECTED checker key, and every
 * bound field is well-formed. Never anchor an unverified pin. */
export function anchorMemoPayload(pin: Signed<AnchorDoc>, checkerPublicKeyHex: string): string {
  let snap: Signed<AnchorDoc>;
  try { snap = snapshotFreeze(pin) as Signed<AnchorDoc>; }
  catch (e) { throw new SolanaAnchorError(`anchor pin malformed: ${errorText(e)}`); }
  const problem = signedEnvelopeProblem(snap, AUTO_DOMAINS.anchor, "anchor pin");
  if (problem) throw new SolanaAnchorError(problem);
  if (!isHex64(checkerPublicKeyHex) || snap.publicKeyHex !== checkerPublicKeyHex)
    throw new SolanaAnchorError("anchor pin signer is not the expected checker key");
  const strict = strictKeys(snap.doc, ["v", "policyHash", "envelopeHash", "epoch",
    "anchorSeq", "receiptCount", "headHash", "budgetStateHash", "issuedAt",
    "ledgerCounter", "totalDebitMilli", "budgetAvailableMilli"], "anchor doc");
  if (strict) throw new SolanaAnchorError(strict);
  const d = snap.doc;
  for (const f of ["v", "policyHash", "envelopeHash", "epoch", "anchorSeq",
      "receiptCount", "headHash", "budgetStateHash", "issuedAt"] as const)
    if (!Object.hasOwn(d, f))
      throw new SolanaAnchorError(`anchor pin missing required field ${f}; refusing to anchor`);
  for (const f of ["ledgerCounter", "totalDebitMilli", "budgetAvailableMilli"] as const)
    if (d[f] !== undefined && (!Number.isSafeInteger(d[f]) || (d[f] as number) < 0))
      throw new SolanaAnchorError(`anchor pin ${f} malformed; refusing to anchor`);
  if (Number.isSafeInteger(d.issuedAt) && d.issuedAt > Date.now() + 300_000)
    throw new SolanaAnchorError("anchor pin issuedAt is in the future; refusing to anchor");
  if (d.v !== 1 || !isHex64(d.policyHash) || !isHex64(d.envelopeHash) ||
      !isHex64(d.headHash) || !isHex64(d.budgetStateHash) ||
      !Number.isSafeInteger(d.epoch) || d.epoch < 0 ||
      !Number.isSafeInteger(d.anchorSeq) || d.anchorSeq < 1 ||
      !Number.isSafeInteger(d.receiptCount) || d.receiptCount < 0 ||
      !Number.isSafeInteger(d.issuedAt) || d.issuedAt < 0)
    throw new SolanaAnchorError("anchor pin fields malformed; refusing to anchor");
  if (!verifyDoc(checkerPublicKeyHex, AUTO_DOMAINS.anchor, d, snap.signatureHex))
    throw new SolanaAnchorError("anchor pin signature does not verify; refusing to anchor");
  return [ANCHOR_MEMO_PREFIX, hashJson(snap), d.policyHash, d.envelopeHash,
    String(d.receiptCount), d.headHash, String(d.anchorSeq)].join(":");
}
const MEMO_RE = new RegExp(
  `^${ANCHOR_MEMO_PREFIX.replaceAll("/", "\\/")}:([0-9a-f]{64}):([0-9a-f]{64}):([0-9a-f]{64}):(0|[1-9][0-9]{0,15}):([0-9a-f]{64}):([1-9][0-9]{0,15})$`);
export function parseAnchorMemo(memo: unknown): AnchorMemoFields | null {
  try {
    if (typeof memo !== "string" || memo.length > 512) return null;
    const m = MEMO_RE.exec(memo);
    if (!m) return null;
    const receiptCount = Number(m[4]); const anchorSeq = Number(m[6]);
    if (!Number.isSafeInteger(receiptCount) || !Number.isSafeInteger(anchorSeq)) return null;
    return { pinHash: m[1], policyHash: m[2], envelopeHash: m[3],
      receiptCount, headHash: m[5], anchorSeq };
  } catch { return null; }
}

/* ---------------- legacy transaction (zero-dep) ---------------- */
const compactU16 = (n: number): Buffer => {
  const out: number[] = [];
  let v = n;
  for (;;) {
    let b = v & 0x7f; v >>= 7;
    if (v > 0) b |= 0x80;
    out.push(b);
    if (v === 0) break;
  }
  return Buffer.from(out);
};
export interface BuiltMemoTx {
  txBase64: string; signature: string; payer: string; memo: string;
  messageBytes: number;
}
/** Build + sign a legacy Solana tx: one Memo instruction, payer is
 * sole signer and the memo account (so the memo is attributable to
 * the payer key). Deterministic given blockhash. */
export function buildMemoTransaction(input: {
  payerKey: KeyPair; recentBlockhash: string; memo: string;
  checkerPublicKeyHex?: string;
}): BuiltMemoTx {
  const snap = snapshotFreeze(input) as typeof input;
  const memoBytes = Buffer.from(snap.memo, "utf8");
  if (memoBytes.length === 0 || memoBytes.length > 512)
    throw new SolanaAnchorError("memo must be 1..512 bytes");
  if (parseAnchorMemo(snap.memo) === null)
    throw new SolanaAnchorError("memo is not a strict anchor payload; refusing to sign arbitrary memo");
  const blockhash = base58Decode(snap.recentBlockhash, 32);
  if (!blockhash) throw new SolanaAnchorError("recentBlockhash must be base58 32 bytes");
  const payer = solanaAddressOf(snap.payerKey.publicKeyHex);
  if (snap.payerKey.testOnly !== true)
    throw new SolanaAnchorError("payer key must be a yard testOnly key (ephemeral devnet only, never a real wallet)");
  const keyProblem = keyMaterialProblem(snap.payerKey);
  if (keyProblem) throw new SolanaAnchorError(`payer key material refused: ${keyProblem}`);
  if (snap.checkerPublicKeyHex !== undefined &&
      snap.checkerPublicKeyHex === snap.payerKey.publicKeyHex)
    throw new SolanaAnchorError("payer key must differ from checker key (key separation)");
  const memoProgram = base58Decode(MEMO_PROGRAM_ID, 32)!;
  const message = Buffer.concat([
    Buffer.from([1, 0, 1]), // 1 signer, 0 readonly-signed, 1 readonly-unsigned (memo program)
    compactU16(2),
    Buffer.from(snap.payerKey.publicKeyHex, "hex"), memoProgram,
    blockhash,
    compactU16(1), // one instruction
    Buffer.from([1]), // programIdIndex = memo program
    compactU16(1), Buffer.from([0]), // accounts: payer (signer)
    compactU16(memoBytes.length), memoBytes,
  ]);
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX,
    Buffer.from(snap.payerKey.privateKeyHex, "hex")]), format: "der", type: "pkcs8" });
  const signature = sign(null, message, priv);
  const tx = Buffer.concat([compactU16(1), signature, message]);
  if (tx.length > 1232) throw new SolanaAnchorError("transaction exceeds Solana packet limit");
  return { txBase64: tx.toString("base64"), signature: base58Encode(signature),
    payer, memo: snap.memo, messageBytes: message.length };
}

/* ---------------- devnet RPC (injectable fetch) ---------------- */
export type FetchFn = (url: string, init: { method: string;
  headers: Record<string, string>; body: string }) =>
  Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;
const defaultFetch: FetchFn = (url, init) => fetch(url, init) as ReturnType<FetchFn>;

function assertDevnetRpc(rpcUrl: string | undefined): string {
  const url = rpcUrl ?? SOLANA_DEVNET_RPC;
  if (url !== SOLANA_DEVNET_RPC)
    throw new SolanaAnchorError(
      `RPC URL refused: this module is devnet-only and pins ${SOLANA_DEVNET_RPC} (no mainnet path)`);
  return url;
}
async function rpc(fetchFn: FetchFn, method: string, params: unknown[]): Promise<unknown> {
  const res = await fetchFn(SOLANA_DEVNET_RPC, { method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  if (!res.ok) throw new SolanaAnchorError(`devnet RPC ${method} HTTP ${res.status}`);
  const body = await res.json() as { result?: unknown; error?: unknown };
  if (!body || typeof body !== "object") throw new SolanaAnchorError(`devnet RPC ${method}: malformed response`);
  if (body.error) throw new SolanaAnchorError(
    `devnet RPC ${method} error: ${errorText(body.error).slice(0, 200)}`);
  return body.result;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface DevnetAnchorResult {
  cluster: "devnet"; signature: string; payer: string; memo: string;
  slot: number | null; explorerUrl: string;
}
async function assertDevnetGenesis(fetchFn: FetchFn): Promise<void> {
  const genesis = await rpc(fetchFn, "getGenesisHash", []);
  if (genesis !== SOLANA_DEVNET_GENESIS)
    throw new SolanaAnchorError(
      "RPC genesis hash is not Solana devnet; refusing (endpoint identity check)");
}
/** Anchor a verified pin on devnet. Payer must already hold devnet
 * SOL (web faucet; no auto-airdrop exists). Genesis-checked, sends
 * once, polls to FINALIZED only (confirmed can reorg away) or a
 * bounded timeout. Every post-signing error names the signature so
 * the caller can poll before any resend. */
export async function anchorPinOnDevnet(input: {
  pin: Signed<AnchorDoc>; checkerPublicKeyHex: string; payerKey: KeyPair;
  rpcUrl?: string; fetchFn?: FetchFn; confirmPolls?: number; pollMs?: number;
}): Promise<DevnetAnchorResult> {
  assertDevnetRpc(input.rpcUrl);
  const fetchFn = input.fetchFn ?? defaultFetch;
  const memo = anchorMemoPayload(input.pin, input.checkerPublicKeyHex);
  if (input.payerKey.publicKeyHex === input.checkerPublicKeyHex)
    throw new SolanaAnchorError("payer key must differ from checker key (key separation)");
  const payer = solanaAddressOf(input.payerKey.publicKeyHex);
  await assertDevnetGenesis(fetchFn);
  const balance = await rpc(fetchFn, "getBalance", [payer, { commitment: "confirmed" }]) as
    { value?: unknown };
  if (!Number.isSafeInteger(balance?.value))
    throw new SolanaAnchorError("devnet getBalance malformed");
  if ((balance.value as number) < MEMO_FEE_LAMPORTS)
    throw new SolanaAnchorError(
      `devnet payer ${payer} balance ${balance.value} lamports cannot cover the ${MEMO_FEE_LAMPORTS} lamport memo fee. ` +
      "Fund it once at https://faucet.solana.com (select devnet; public RPC requestAirdrop closed Dec 2026, HTTP 410), then re-run. Anchor not sent.");
  const bh = await rpc(fetchFn, "getLatestBlockhash", [{ commitment: "finalized" }]) as
    { value?: { blockhash?: unknown } };
  if (typeof bh?.value?.blockhash !== "string")
    throw new SolanaAnchorError("devnet getLatestBlockhash malformed");
  const built = buildMemoTransaction({ payerKey: input.payerKey,
    recentBlockhash: bh.value.blockhash, memo,
    checkerPublicKeyHex: input.checkerPublicKeyHex });
  const pollMs = Number.isSafeInteger(input.pollMs)
    ? Math.min(Math.max(input.pollMs as number, 0), 10_000) : 1000;
  try {
  const sent = await rpc(fetchFn, "sendTransaction",
    [built.txBase64, { encoding: "base64", preflightCommitment: "confirmed" }]);
  if (sent !== built.signature)
    throw new SolanaAnchorError("devnet sendTransaction returned a different signature; outcome unknown, do not resend blindly");
  const polls = Number.isSafeInteger(input.confirmPolls)
    ? Math.min(Math.max(input.confirmPolls as number, 1), 120) : 30;
  for (let i = 0; i < polls; i++) {
    const st = await rpc(fetchFn, "getSignatureStatuses",
      [[built.signature], { searchTransactionHistory: true }]) as
      { value?: Array<{ slot?: unknown; err?: unknown; confirmationStatus?: unknown } | null> };
    const s = Array.isArray(st?.value) ? st.value[0] : null;
    if (s) {
      if (s.err !== null && s.err !== undefined)
        throw new SolanaAnchorError("devnet anchor transaction failed on chain (err set); not anchored");
      if (s.confirmationStatus === "finalized")
        return { cluster: "devnet", signature: built.signature, payer, memo,
          slot: Number.isSafeInteger(s.slot) ? s.slot as number : null,
          explorerUrl: `https://explorer.solana.com/tx/${built.signature}?cluster=devnet` };
    }
    if (i < polls - 1) await sleep(pollMs);
  }
  throw new SolanaAnchorError(
    `devnet anchor sent but not finalized after polling; verify by signature before any resend`);
  } catch (e) {
    throw new SolanaAnchorError(
      `devnet anchor signature ${built.signature}: ${errorText(e)} (poll this signature before any resend)`);
  }
}

export interface DevnetAnchorCheck {
  ok: boolean; problems: string[]; slot: number | null;
  blockTime: number | null; payer: string | null; memo: string | null;
}
/** Strict legacy wire parser for the exact tx shape this module
 * builds. Returns fields or a problem string; never throws. */
function parseMemoWire(tx: Buffer): { signature: string; payer: string;
    memo: string; messageBytes: Buffer; signatureBytes: Buffer } | string {
  try {
    let off = 0;
    const take = (n: number): Buffer | null => {
      if (off + n > tx.length) return null;
      const b = tx.subarray(off, off + n); off += n; return b;
    };
    const compact = (): number | null => {
      let value = 0; let shift = 0;
      for (let i = 0; i < 3; i++) {
        const b = take(1); if (!b) return null;
        value |= (b[0] & 0x7f) << shift; shift += 7;
        if ((b[0] & 0x80) === 0) return value;
      }
      return null;
    };
    if (compact() !== 1) return "wire tx must carry exactly one signature";
    const signatureBytes = take(64); if (!signatureBytes) return "wire tx truncated at signature";
    const messageStart = off;
    const header = take(3); if (!header) return "wire tx truncated at header";
    if (header[0] >= 0x80) return "versioned transactions refused (legacy only)";
    if (header[0] !== 1 || header[1] !== 0 || header[2] !== 1)
      return "wire header must be 1 signer, 0 readonly-signed, 1 readonly-unsigned";
    if (compact() !== 2) return "wire tx must carry exactly two account keys";
    const payerBytes = take(32); const programBytes = take(32);
    if (!payerBytes || !programBytes) return "wire tx truncated at account keys";
    if (base58Encode(programBytes) !== MEMO_PROGRAM_ID)
      return "second account key is not the Memo program";
    if (payerBytes.equals(programBytes)) return "payer and memo program keys collide";
    if (!take(32)) return "wire tx truncated at blockhash";
    if (compact() !== 1) return "wire tx must carry exactly one instruction";
    const programIndex = take(1);
    if (!programIndex || programIndex[0] !== 1) return "instruction program index must be the Memo program";
    if (compact() !== 1) return "memo instruction must carry exactly one account";
    const accountIndex = take(1);
    if (!accountIndex || accountIndex[0] !== 0) return "memo instruction account must be the payer";
    const dataLen = compact();
    if (dataLen === null || dataLen === 0 || dataLen > 512) return "memo data length malformed";
    const data = take(dataLen); if (!data) return "wire tx truncated at memo data";
    if (off !== tx.length) return "wire tx has trailing bytes";
    return { signature: base58Encode(signatureBytes),
      payer: base58Encode(payerBytes), memo: data.toString("utf8"),
      messageBytes: tx.subarray(messageStart), signatureBytes };
  } catch { return "wire tx parse failed"; }
}
/** Verify a devnet anchor tx against a pin from WIRE BYTES: the RPC
 * is asked for base64, this module parses strictly and verifies the
 * Ed25519 signature over the message itself, so a lying RPC cannot
 * forge the memo/payer/signature content. Slot/blockTime/meta.err
 * remain RPC-reported (labelled as such in docs); genesis is
 * checked. Never throws on hostile shapes. */
export async function verifyDevnetAnchor(input: {
  signature: string; pin: Signed<AnchorDoc>; checkerPublicKeyHex: string;
  expectedPayer?: string; rpcUrl?: string; fetchFn?: FetchFn;
}): Promise<DevnetAnchorCheck> {
  const problems: string[] = [];
  let slot: number | null = null; let blockTime: number | null = null;
  let payer: string | null = null; let memo: string | null = null;
  try {
    assertDevnetRpc(input.rpcUrl);
    if (!base58Decode(input.signature, 64)) {
      return { ok: false, problems: ["signature must be base58 64 bytes"],
        slot, blockTime, payer, memo };
    }
    const expectedMemo = anchorMemoPayload(input.pin, input.checkerPublicKeyHex);
    const fetchFn = input.fetchFn ?? defaultFetch;
    await assertDevnetGenesis(fetchFn);
    const tx = await rpc(fetchFn, "getTransaction",
      [input.signature, { encoding: "base64", commitment: "finalized",
        maxSupportedTransactionVersion: 1 }]) as {
        slot?: unknown; blockTime?: unknown;
        meta?: { err?: unknown; innerInstructions?: unknown };
        transaction?: unknown;
      } | null;
    if (!tx || typeof tx !== "object") {
      return { ok: false, problems: ["transaction not found on devnet (not finalized or wrong cluster)"],
        slot, blockTime, payer, memo };
    }
    slot = Number.isSafeInteger(tx.slot) && (tx.slot as number) > 0 ? tx.slot as number : null;
    if (slot === null) problems.push("transaction slot malformed (RPC-reported)");
    blockTime = Number.isSafeInteger(tx.blockTime) ? tx.blockTime as number : null;
    if (blockTime === null) problems.push("transaction blockTime missing (RPC-reported)");
    else if (blockTime * 1000 < input.pin.doc.issuedAt - 300_000)
      problems.push("transaction blockTime predates pin issuedAt (RPC-reported)");
    if (!tx.meta || tx.meta.err !== null) problems.push("transaction meta.err is set (failed on chain)");
    const inner = tx.meta?.innerInstructions;
    if (inner !== null && inner !== undefined &&
        !(Array.isArray(inner) && inner.length === 0))
      problems.push("transaction carries inner instructions (not a plain memo anchor)");
    const wire = tx.transaction;
    if (!Array.isArray(wire) || wire.length !== 2 || wire[1] !== "base64" ||
        typeof wire[0] !== "string" || wire[0].length > 4096) {
      problems.push("transaction wire bytes malformed (expected [base64, \"base64\"])");
    } else {
      const bytes = Buffer.from(wire[0], "base64");
      if (bytes.toString("base64") !== wire[0]) problems.push("transaction base64 is non-canonical");
      const parsed = parseMemoWire(bytes);
      if (typeof parsed === "string") problems.push(parsed);
      else {
        payer = parsed.payer; memo = parsed.memo;
        if (parsed.signature !== input.signature)
          problems.push("wire signature does not match the queried signature");
        if (input.expectedPayer !== undefined && payer !== input.expectedPayer)
          problems.push("transaction payer does not match expected payer");
        if (memo !== expectedMemo)
          problems.push("memo payload does not match the pin (pinHash/policy/envelope/count/head/seq)");
        const payerBytes = base58Decode(payer, 32);
        let sigOk = false;
        try {
          const pub = createPublicKey({ key: Buffer.concat([
            Buffer.from("302a300506032b6570032100", "hex"), payerBytes!]),
            format: "der", type: "spki" });
          sigOk = verify(null, parsed.messageBytes, pub, parsed.signatureBytes);
        } catch { sigOk = false; }
        if (!sigOk) problems.push("Ed25519 signature does not verify over wire message for payer key");
      }
    }
  } catch (e) {
    problems.push(errorText(e));
  }
  return { ok: problems.length === 0, problems, slot, blockTime, payer, memo };
}
