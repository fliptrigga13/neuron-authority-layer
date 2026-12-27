# Solana devnet receipt anchoring

Hash-and-counters anchor pin publication on Solana **devnet** via the Memo
program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`).

## What it proves

A signed `AnchorDoc` pin (policy hash, envelope hash, receipt count,
head hash, anchor sequence) existed by the anchored slot. A receipt
log that truncates or forks below the pinned head contradicts a
public timestamp. `verifyAnchorPin` still checks the log against the
pin; anchoring only gives the pin an outside witness.

It does not prove receipts are true, actions happened, or the
checker is correct. No receipt payload or personal data goes on
chain: the memo is hashes and counters only.

Memo format (strict, versioned):

```
neuron-authority-anchor/v1:<pinHash>:<policyHash>:<envelopeHash>:<receiptCount>:<headHash>:<anchorSeq>
```

`pinHash` is the canonical-JSON SHA-256 of the whole signed pin
envelope, so the full pin (budget state, issued-at, signature) is
bound even though only summary fields are readable on chain.

## Fences

- Devnet only, enforced in code: the RPC URL is pinned to
  `https://api.devnet.solana.com`; any other URL (including
  mainnet) is refused before a request is made. There is no
  mainnet path in this module.
- Payer is an ephemeral yard keypair. Never import a real wallet
  key. Devnet SOL has no value; devnet data can be reset and
  carries no economic security claim.
- No auto-airdrop: the public devnet RPC faucet closed in
  December 2026 (`requestAirdrop` returns HTTP 410). Fund the
  ephemeral payer once at https://faucet.solana.com (select
  devnet). One 0.5 SOL drip covers roughly 100,000 memo fees.
- Unverified pins are refused: envelope strictness, expected
  checker key, field grammar, and signature are checked before
  anything is signed or sent.
- Verification reads wire bytes (base64), parses strictly, and
  verifies the Ed25519 signature itself, so a lying RPC cannot
  forge memo, payer, or signature content. Slot, block time, and
  on-chain error remain RPC-reported. Wrong memo, wrong payer,
  missing transaction, inner instructions, or a non-devnet genesis
  hash all return `ok: false` with named problems.
- Receipt count, anchor sequence, timing, and payer address are
  public on chain (hashes and counters, not hash-only). Anyone can
  link anchors from one payer; rotate ephemeral payers if cadence
  privacy matters.

## Run

```sh
node scripts/devnet-anchor.ts   # creates .devnet-payer.json (gitignored)
# fund the printed payer at https://faucet.solana.com (devnet), re-run
```

The script anchors a synthetic demo pin, then verifies it back from
RPC and prints the explorer link. Library entry points:
`anchorMemoPayload`, `buildMemoTransaction`, `anchorPinOnDevnet`,
`verifyDevnetAnchor` in `src/solana-anchor.ts` (zero dependencies;
legacy transaction built and Ed25519-signed locally).

## Status

Yard prototype. No Neuron affiliation or integration, no mainnet,
no money, no production claim. One synthetic demo anchor pin landed
on devnet 2026-12-27, finalized slot 537593717, payer
`HqH9P6oM6Xwc2oXCZJZuy8wqBY8wPSVijaTfH7zwSzxv`:
https://explorer.solana.com/tx/vxPwBXCFVHWc6xdkrf63v42qn9xyCFUdPTJu7Ne2S7zvsTXKYPrj4NxoJkXJdh4UEebPnBA79445fyKWXNaLcgW?cluster=devnet
Pin proof (checker public key + signed pin, no private material):
`docs/devnet-anchor-proof.json`. It is a demo pin over synthetic
hashes, not a production receipt log; claim exactly that.
