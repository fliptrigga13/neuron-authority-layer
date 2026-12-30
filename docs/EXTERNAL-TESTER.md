# External tester pack — 10 minutes, one command

You clone the repo, run one command, paste back one summary block.
That is the whole job. Your run is proof in hands that are not ours.

## Claim fence, plain first

Synthetic yard prototype. No Neuron affiliation/integration, no
mainnet, no money, no production or person-protection claim.
Devnet is a test cluster, data can reset, no economic security.
Gemini audit zero proven breaks was v0.7.7 code reading + probes,
not a professional security audit. GitHub Actions ran green on main on
2026-12-28; CI is a check, not a security audit.

## Prerequisites

- Node 22.18+ within the 22 line, or 23.6+ (`node --version`).
  Node 23.0 to 23.5 cannot start the pack. Much older Node (before
  native TypeScript support) fails with a raw loader error before
  the pack can print its plain message. Either way that is a
  blocked run, not a code failure: upgrade Node and re-run.
- Tested by the maintainer on Linux. Windows and macOS runs are
  welcome and useful, but untested here; a platform failure there
  may be platform, not checker logic. Report it as it reads.
- git, to clone. A downloaded zip also works; the commit line then
  reads `unknown (not a git clone of this repo)`, which is fine.
  A modified tree shows the commit with a `+dirty` marker.
- No `npm install`. Zero dependencies. Nothing to download.
- No keys, no wallet, no faucet, no account. If any step ever seems
  to ask for a seed phrase, private key, or wallet connection, stop
  and report it. That is never part of this pack.
- `scripts/devnet-anchor.ts` is a write-path demo for the maintainer.
  It is not part of the tester journey. Do not run it.

## Run

```sh
git clone https://github.com/fliptrigga13/neuron-authority-layer
cd neuron-authority-layer
node scripts/tester-pack.ts
```

That default run is offline. An offline guard blocks network calls
inside the demos while they run (defense in depth inside the demo
processes, not a sandbox). Expected shape:

```text
--- tester-pack summary (paste this block back) ---
os: <your os> <arch>
node: <your version, 22.18+ within 22, or 23.6+>
commit: <short hash>
PASS node-version — ...
PASS synthetic-demo — 5 expected lines asserted, exit 0, offline guard on
PASS approver-demo — 4 expected lines asserted, exit 0, offline guard on
SKIP full-test-suite — not run; add --full (or npm test)
SKIP devnet-anchor-verify (read-only) — not run; add --devnet (network, read-only, no wallet)
tester-pack: 3 PASS, 0 FAIL, 2 SKIP
fence: Synthetic yard prototype. No Neuron affiliation/integration, no
mainnet, no money, no production or person-protection claim. Devnet is a
test cluster, data can reset, no economic security. Gemini audit zero
proven breaks was v0.7.7 code reading + probes, not a professional
security audit. GitHub Actions ran green on main on 2026-12-28; CI
is a check, not a security audit.
--- end summary ---
```

Optional, each separate:

```sh
node scripts/tester-pack.ts --full    # adds the whole test suite, offline
node scripts/tester-pack.ts --devnet  # adds read-only devnet anchor verify
```

`--full` pass line names exact counts from your run. In a tree
without `.github/workflows/ci.yml` (for example a zip download) one
CI byte-equality test skips; the pack reports the skipped count it
actually saw, never a rounded number.

`--devnet` reads one published anchor transaction on Solana devnet
(test cluster) and checks the memo, payer, and signature against
`docs/devnet-anchor-proof.json`. It writes nothing and needs no
wallet. A network, RPC, or devnet-reset failure reports SKIP /
UNKNOWN. Unknown is never PASS, and it is not a code FAIL either.

## What each check proves, and does not prove

- `synthetic-demo`: allow, replay-refuse, unknown-halt, and Tier 3
  escalate verdicts fire on synthetic cases, and the offline receipt
  log verifies while a truncated log does not. It does not prove
  production safety, real money handling, or person protection.
- `approver-demo`: a Tier 2 action queues, a named approver signs
  the exact rendering locally, the gateway executes once, and the
  receipt chain verifies. In-process and localhost only; no TLS, no
  quorum, no push channel. The rendering expiry showing a 2027 date
  is a fixed test fixture clock, expected.
- `full-test-suite`: the regression suite passes on your machine,
  offline. Passing tests bound what was tested; they are not a
  professional security audit.
- `devnet-anchor-verify`: the published demo pin really sits on
  devnet at the named slot with the named memo and payer. Devnet
  data can reset and carries no economic security.

## Report back

Paste only the summary block between the `--- tester-pack summary`
and `--- end summary ---` lines. That block carries OS, Node
version, commit, and per-check verdicts. Nothing else is needed:
no home paths, no usernames, no environment dump, no full
scrollback, no key files, no zips.

Use `docs/tester-report-template.md`, or open a GitHub issue with
the External tester report template. If you find a proven break,
report it privately first through `SECURITY.md` instead of posting
exploit detail in public.

A FAIL line with its detail is a useful report. A blocked run
(old Node, no network for `--devnet`) reported as blocked is also
useful. Do not round a SKIP up to a PASS.
