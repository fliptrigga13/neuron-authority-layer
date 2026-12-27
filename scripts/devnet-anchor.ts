// Live DEVNET anchor demo. Ephemeral payer persisted to a gitignored
// local file so it can be funded once at https://faucet.solana.com
// (devnet) and reused. Hash-only memo. Never mainnet, never a real
// wallet key. Usage: node scripts/devnet-anchor.ts
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { generateTestKey, signed, type KeyPair } from "../src/keys.ts";
import { AUTO_DOMAINS, type AnchorDoc } from "../src/autonomous.ts";
import { anchorPinOnDevnet, solanaAddressOf, verifyDevnetAnchor } from "../src/solana-anchor.ts";
import { hashJson } from "../src/canonical.ts";

const payerFile = process.env.DEVNET_PAYER_FILE ?? ".devnet-payer.json";
let payer: KeyPair;
if (existsSync(payerFile)) {
  payer = JSON.parse(readFileSync(payerFile, "utf8")) as KeyPair;
} else {
  payer = generateTestKey("devnet-payer-ephemeral");
  writeFileSync(payerFile, JSON.stringify(payer), { mode: 0o600 });
  console.log(`created ephemeral payer file ${payerFile} (gitignored, devnet only)`);
}
// Persist checker + pin so a landed tx stays presentable/recomputable
// (demo proof artifact, gitignored). Reuse on re-runs: no duplicate
// synthetic pins.
const proofFile = process.env.DEVNET_PROOF_FILE ?? ".devnet-anchor-proof.json";
if (existsSync(proofFile)) {
  const saved = JSON.parse(readFileSync(proofFile, "utf8"));
  const res = await anchorPinOnDevnet({ pin: saved.pin,
    checkerPublicKeyHex: saved.checkerPublicKeyHex, payerKey: payer });
  console.log(JSON.stringify(res, null, 2));
  const check = await verifyDevnetAnchor({ signature: res.signature, pin: saved.pin,
    checkerPublicKeyHex: saved.checkerPublicKeyHex, expectedPayer: res.payer });
  console.log("verify:", JSON.stringify(check, null, 2));
  if (!check.ok) process.exit(1);
  process.exit(0);
}
const checker = generateTestKey("checker");
const doc: AnchorDoc = { v: 1,
  policyHash: hashJson({ demo: "policy" }), envelopeHash: hashJson({ demo: "envelope" }),
  epoch: 1, anchorSeq: 1, receiptCount: 1, headHash: hashJson({ demo: "head" }),
  budgetStateHash: hashJson({ demo: "budget" }), issuedAt: Date.now(),
  ledgerCounter: 1, totalDebitMilli: 0, budgetAvailableMilli: 0 };
const pin = signed(checker, AUTO_DOMAINS.anchor, doc);
writeFileSync(proofFile, JSON.stringify({ checkerPublicKeyHex: checker.publicKeyHex, pin }),
  { mode: 0o600 });
console.log(`saved demo pin proof to ${proofFile} (gitignored)`);
console.log("payer (ephemeral devnet):", solanaAddressOf(payer.publicKeyHex));
console.log("fund once if needed: https://faucet.solana.com (devnet)");
const res = await anchorPinOnDevnet({ pin, checkerPublicKeyHex: checker.publicKeyHex, payerKey: payer });
console.log(JSON.stringify(res, null, 2));
const check = await verifyDevnetAnchor({ signature: res.signature, pin,
  checkerPublicKeyHex: checker.publicKeyHex, expectedPayer: res.payer });
console.log("verify:", JSON.stringify(check, null, 2));
if (!check.ok) process.exit(1);
