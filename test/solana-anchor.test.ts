import test from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { generateTestKey, signed } from "../src/keys.ts";
import { AUTO_DOMAINS, type AnchorDoc } from "../src/autonomous.ts";
import {
  MEMO_PROGRAM_ID, SOLANA_DEVNET_GENESIS, anchorMemoPayload, anchorPinOnDevnet, base58Decode,
  base58Encode, buildMemoTransaction, parseAnchorMemo, solanaAddressOf,
  verifyDevnetAnchor, type FetchFn,
} from "../src/solana-anchor.ts";

const checker = generateTestKey("checker");
const payer = generateTestKey("devnet-payer");
const doc: AnchorDoc = { v: 1, policyHash: "a".repeat(64), envelopeHash: "b".repeat(64),
  epoch: 1, anchorSeq: 3, receiptCount: 42, headHash: "c".repeat(64),
  budgetStateHash: "d".repeat(64), issuedAt: 1_767_000_000_000,
  ledgerCounter: 7, totalDebitMilli: 1200, budgetAvailableMilli: 8800 };
const pin = signed(checker, AUTO_DOMAINS.anchor, doc);
const BLOCKHASH = base58Encode(Buffer.alloc(32, 9));

test("base58 round-trips and refuses non-canonical/hostile input", () => {
  for (const n of [0, 1, 32, 64]) {
    const bytes = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37) % 256));
    if (n === 0) { assert.equal(base58Encode(bytes), ""); continue; }
    assert.deepEqual(base58Decode(base58Encode(bytes), n), bytes);
  }
  assert.equal(base58Decode("0OIl"), null); // chars outside alphabet
  assert.equal(base58Decode("1".repeat(2000)), null); // over length bound
  assert.equal(base58Decode(42 as never), null);
  assert.equal(base58Decode(base58Encode(Buffer.alloc(32, 1)), 64), null);
  assert.equal(base58Decode(MEMO_PROGRAM_ID, 32)?.length, 32);
});

test("memo payload binds pin hash and fields; parse is strict", () => {
  const memo = anchorMemoPayload(pin, checker.publicKeyHex);
  const parsed = parseAnchorMemo(memo);
  assert.equal(parsed?.policyHash, doc.policyHash);
  assert.equal(parsed?.receiptCount, 42);
  assert.equal(parsed?.anchorSeq, 3);
  assert.equal(parseAnchorMemo(memo.replace(":42:", ":042:")), null);
  assert.equal(parseAnchorMemo(memo + ":extra"), null);
  assert.equal(parseAnchorMemo("neuron-authority-anchor/v1:" + "z".repeat(64)), null);
  assert.equal(parseAnchorMemo(null), null);
});

test("unverified or wrong-checker pin is refused before anchoring", () => {
  const other = generateTestKey("other");
  assert.throws(() => anchorMemoPayload(pin, other.publicKeyHex), /expected checker/);
  const forged = { ...pin, doc: { ...doc, receiptCount: 999 } };
  assert.throws(() => anchorMemoPayload(forged, checker.publicKeyHex), /signature/);
  const extra = { ...pin, doc: { ...doc, evil: 1 } } as never;
  assert.throws(() => anchorMemoPayload(extra, checker.publicKeyHex));
});

test("memo tx is a valid signed legacy transaction", () => {
  const memo = anchorMemoPayload(pin, checker.publicKeyHex);
  const built = buildMemoTransaction({ payerKey: payer, recentBlockhash: BLOCKHASH, memo });
  const tx = Buffer.from(built.txBase64, "base64");
  assert.equal(tx[0], 1); // one signature
  const sig = tx.subarray(1, 65); const message = tx.subarray(65);
  assert.equal(base58Encode(sig), built.signature);
  const pub = createPublicKey({ key: Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    Buffer.from(payer.publicKeyHex, "hex")]), format: "der", type: "spki" });
  assert.equal(verify(null, message, pub, sig), true);
  assert.equal(built.payer, solanaAddressOf(payer.publicKeyHex));
  assert.ok(message.includes(Buffer.from(memo, "utf8")));
  assert.throws(() => buildMemoTransaction({ payerKey: payer,
    recentBlockhash: BLOCKHASH, memo: "arbitrary memo" }), /strict anchor/);
  assert.throws(() => buildMemoTransaction({ payerKey: payer,
    recentBlockhash: "not-base58!!", memo }), /Blockhash/);
});

/* Mock devnet RPC: stateful enough for anchor + verify round trip. */
function mockRpc(opts: { balance?: number; txErr?: unknown; memoOverride?: string } = {}) {
  const calls: string[] = [];
  let sentTx = ""; let signature = "";
  const fetchFn: FetchFn = async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    calls.push(method);
    const reply = (result: unknown) => ({ ok: true, status: 200,
      json: async () => ({ jsonrpc: "2.0", id: 1, result }) });
    if (method === "getGenesisHash") return reply(SOLANA_DEVNET_GENESIS);
    if (method === "getBalance") return reply({ value: opts.balance ?? 1_000_000 });
    if (method === "requestAirdrop") return reply(base58Encode(Buffer.alloc(64, 3)));
    if (method === "getLatestBlockhash") return reply({ value: { blockhash: BLOCKHASH } });
    if (method === "sendTransaction") {
      sentTx = params[0];
      signature = base58Encode(Buffer.from(sentTx, "base64").subarray(1, 65));
      return reply(signature);
    }
    if (method === "getSignatureStatuses")
      return reply({ value: [{ slot: 12345, err: opts.txErr ?? null,
        confirmationStatus: "finalized" }] });
    if (method === "getTransaction") {
      let wire = sentTx;
      if (!wire || opts.memoOverride) {
        const memo = opts.memoOverride ?? anchorMemoPayload(pin, checker.publicKeyHex);
        wire = buildMemoTransaction({ payerKey: payer, recentBlockhash: BLOCKHASH,
          memo }).txBase64;
        signature = base58Encode(Buffer.from(wire, "base64").subarray(1, 65));
      }
      return reply({ slot: 12345, blockTime: 1_767_000_100,
        meta: { err: opts.txErr ?? null, innerInstructions: null },
        transaction: [wire, "base64"] });
    }
    throw new Error(`unexpected RPC ${method}`);
  };
  return { fetchFn, calls };
}

test("anchor + verify round trip against mock devnet", async () => {
  const { fetchFn, calls } = mockRpc();
  const res = await anchorPinOnDevnet({ pin, checkerPublicKeyHex: checker.publicKeyHex,
    payerKey: payer, fetchFn, pollMs: 1 });
  assert.equal(res.cluster, "devnet");
  assert.equal(res.slot, 12345);
    assert.ok(!calls.includes("requestAirdrop"));
  const check = await verifyDevnetAnchor({ signature: res.signature, pin,
    checkerPublicKeyHex: checker.publicKeyHex,
    expectedPayer: solanaAddressOf(payer.publicKeyHex), fetchFn });
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.slot, 12345);
});

test("unfunded payer refuses with faucet instruction, nothing sent", async () => {
  const { fetchFn, calls } = mockRpc({ balance: 0 });
  await assert.rejects(anchorPinOnDevnet({ pin, checkerPublicKeyHex: checker.publicKeyHex,
    payerKey: payer, fetchFn, pollMs: 1 }), /faucet\.solana\.com/);
  assert.ok(!calls.includes("sendTransaction"));
  assert.ok(!calls.includes("requestAirdrop"));
});

test("mainnet or any non-devnet RPC URL is refused, no request made", async () => {
  let called = false;
  const fetchFn: FetchFn = async () => { called = true; throw new Error("must not call"); };
  await assert.rejects(anchorPinOnDevnet({ pin, checkerPublicKeyHex: checker.publicKeyHex,
    payerKey: payer, rpcUrl: "https://api.mainnet-beta.solana.com", fetchFn }), /devnet-only/);
  const check = await verifyDevnetAnchor({ signature: base58Encode(Buffer.alloc(64, 1)),
    pin, checkerPublicKeyHex: checker.publicKeyHex,
    rpcUrl: "https://api.mainnet-beta.solana.com", fetchFn });
  assert.equal(check.ok, false);
  assert.equal(called, false);
});

test("verify fails closed: wrong memo, on-chain err, wrong payer, missing tx", async () => {
  const sig = buildMemoTransaction({ payerKey: payer, recentBlockhash: BLOCKHASH,
    memo: anchorMemoPayload(pin, checker.publicKeyHex) }).signature;
  const wrongMemo = mockRpc({ memoOverride: anchorMemoPayload(
    signed(checker, AUTO_DOMAINS.anchor, { ...doc, receiptCount: 43 }),
    checker.publicKeyHex) });
  // mock getTransaction echoes queried sig when nothing sent
  let check = await verifyDevnetAnchor({ signature: sig, pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: wrongMemo.fetchFn });
  assert.equal(check.ok, false);
  assert.ok(check.problems.some((p) => p.includes("memo payload")));

  const errTx = mockRpc({ txErr: { InstructionError: [0, "Custom"] } });
  check = await verifyDevnetAnchor({ signature: sig, pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: errTx.fetchFn });
  assert.equal(check.ok, false);

  const good = mockRpc();
  check = await verifyDevnetAnchor({ signature: sig, pin,
    checkerPublicKeyHex: checker.publicKeyHex,
    expectedPayer: solanaAddressOf(generateTestKey("stranger").publicKeyHex),
    fetchFn: good.fetchFn });
  assert.equal(check.ok, false);
  assert.ok(check.problems.some((p) => p.includes("payer")));

  const missing: FetchFn = async (_url, init) => ({ ok: true, status: 200,
    json: async () => ({ result: JSON.parse(init.body).method === "getGenesisHash"
      ? SOLANA_DEVNET_GENESIS : null }) });
  check = await verifyDevnetAnchor({ signature: sig, pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: missing });
  assert.equal(check.ok, false);
  assert.ok(check.problems.some((p) => p.includes("not found")));

  check = await verifyDevnetAnchor({ signature: "bogus!!", pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: missing });
  assert.equal(check.ok, false);
});

test("hostile RPC shapes never throw through verify", async () => {
  const sig = base58Encode(Buffer.alloc(64, 7));
  const hostile: FetchFn = async (_url, init) => ({ ok: true, status: 200,
    json: async () => ({ result: JSON.parse(init.body).method === "getGenesisHash"
      ? SOLANA_DEVNET_GENESIS
      : { slot: "x", meta: null, transaction: ["!!!", "base64"] } }) });
  const check = await verifyDevnetAnchor({ signature: sig, pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: hostile });
  assert.equal(check.ok, false);
  assert.ok(check.problems.length >= 3);
});

test("RA regressions: lying RPC, key separation, pin grammar, NaN polls", async () => {
  // Lying RPC: fabricated wire bytes with garbage signature must fail.
  const memo = anchorMemoPayload(pin, checker.publicKeyHex);
  const genuine = buildMemoTransaction({ payerKey: payer, recentBlockhash: BLOCKHASH, memo });
  const forgedBytes = Buffer.from(genuine.txBase64, "base64");
  forgedBytes[10] ^= 0xff; // corrupt signature
  const lying: FetchFn = async (_url, init) => {
    const { method } = JSON.parse(init.body);
    const result = method === "getGenesisHash" ? SOLANA_DEVNET_GENESIS
      : { slot: 999, blockTime: 1_767_000_100, meta: { err: null, innerInstructions: null },
          transaction: [forgedBytes.toString("base64"), "base64"] };
    return { ok: true, status: 200, json: async () => ({ result }) };
  };
  let check = await verifyDevnetAnchor({ signature: genuine.signature, pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: lying });
  assert.equal(check.ok, false);
  assert.ok(check.problems.some((x) => x.includes("signature")));
  // Wrong genesis refuses before trusting anything.
  const wrongGenesis: FetchFn = async () => ({ ok: true, status: 200,
    json: async () => ({ result: base58Encode(Buffer.alloc(32, 1)) }) });
  check = await verifyDevnetAnchor({ signature: genuine.signature, pin,
    checkerPublicKeyHex: checker.publicKeyHex, fetchFn: wrongGenesis });
  assert.equal(check.ok, false);
  assert.ok(check.problems.some((x) => x.includes("genesis")));
  // Key separation + mismatched payer pair + testOnly runtime fence.
  assert.throws(() => buildMemoTransaction({ payerKey: checker,
    recentBlockhash: BLOCKHASH, memo, checkerPublicKeyHex: checker.publicKeyHex }),
    /key separation/);
  const mismatched = { ...payer, publicKeyHex: generateTestKey("x").publicKeyHex };
  assert.throws(() => buildMemoTransaction({ payerKey: mismatched,
    recentBlockhash: BLOCKHASH, memo }), /key material/);
  assert.throws(() => buildMemoTransaction({ payerKey: { ...payer, testOnly: false } as never,
    recentBlockhash: BLOCKHASH, memo }), /testOnly/);
  // Pin grammar: malformed checkpoint fields and future issuedAt refuse.
  for (const bad of [{ ...doc, totalDebitMilli: "lots" as never },
      { ...doc, budgetAvailableMilli: -1 },
      { ...doc, issuedAt: Date.now() + 86_400_000 }])
    assert.throws(() => anchorMemoPayload(
      signed(checker, AUTO_DOMAINS.anchor, bad), checker.publicKeyHex));
  const { receiptCount: _drop, ...missingField } = doc;
  assert.throws(() => anchorMemoPayload(
    signed(checker, AUTO_DOMAINS.anchor, missingField as never), checker.publicKeyHex),
    /missing required field/);
  // NaN confirmPolls falls back to bounded default and still finalizes.
  const { fetchFn } = mockRpc();
  const res = await anchorPinOnDevnet({ pin, checkerPublicKeyHex: checker.publicKeyHex,
    payerKey: payer, fetchFn, pollMs: 1, confirmPolls: Number.NaN });
  assert.equal(res.slot, 12345);
});
