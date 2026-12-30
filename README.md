# Neuron Authority Layer

Plain version. Thirty seconds.

An AI agent wants to act. This layer checks first. A human signs the policy and the budget once. Inside that budget, the machine runs alone. Outside it, the action stops and waits for a named human to approve the exact action. Every verdict leaves a signed receipt that anyone can check later.

Limit, plain, first screen: Tier 2 actions, including
`external_send`, `data_release`, and `permission_change`, and
amount-above-ask-first-bound cases, can auto-allow inside the
pre-signed envelope limits without fresh named human approval for
each action. Tier 3 irreversible or
person-affecting actions have no auto-allow path in this prototype.
Synthetic yard prototype only. No Neuron affiliation or integration,
no mainnet, no money movement, no production or person-protection
claim.

What is proven today, in the yard only:

1. 296 tests pass, three identical runs, clean clone checked.
2. An outside Gemini audit closed at zero proven breaks on v0.7.7.
3. One demo anchor pin is live on Solana devnet, finalized, test cluster, no value.
4. The gateway approver flow runs local only. Tier 3 actions have no auto path at any budget.

What is not proven, said plain:

No Neuron integration yet. No mainnet. No money movement. No production claim. No person protection claim. GitHub Actions ran green on main on 2026-12-28; CI is a check, not a security audit.

Run it:

node scripts/tester-pack.ts

That one command is the stranger tester pack, offline by default.
Full guide: docs/EXTERNAL-TESTER.md. Other commands sit in the Run
it section below.

Next real step: one live pilot with a runtime partner. Written terms first. Then plugin hooks, receipt posting, allowance read access, approver channel, testnet endpoint.

Full detail, threat model, and audit history sit below this section, unchanged.

## Stranger testers wanted: stranger proof is zero as of 2026-12-28

Stranger proof for this repo is zero as of 2026-12-28. The 296/296 result in each of three maintainer runs on Dec 27-28, at frozen baseline `028d1286b255df5c5b8822731d2ced1fc6b6cf8d`, is maintainer proof, not stranger proof. A stranger run is missing evidence, not a finished safety claim.

Known limits, plain, before you run anything: this is a synthetic yard prototype, not a live deployment. The repo name is not a claim of Neuron affiliation or integration. There is no mainnet, no money movement, no production safety claim, and no claim to protect people. Tier 2 actions, including `external_send`, `data_release`, and `permission_change`, can auto-allow inside pre-signed envelope limits without fresh named human approval for each action. Complete mediation, key custody, and registry honesty are host duties this prototype does not enforce: if the host bypasses the prototype, it cannot see or stop the action; if signing keys are compromised, an envelope can look authorized when it is not; if the registry is dishonest, records and checks relying on it can be false. In the prototype policy path, Tier 3 irreversible or person-affecting actions have no auto-allow path and are designed to require named human approval bound to the exact payload. That is not a deployment guarantee.

To test: you need Git, Node 22.18+ within the 22 line, or 23.6+
(`node --version`), and network access to clone. Node 23.0 to 23.5
cannot start the pack. A GitHub account is needed only if you report. Inspect the code before running it, use a disposable clone, and keep wallet keys and secrets out of the environment. The default tester pack run itself is offline, with no package install, wallet, or keys. Run `node scripts/tester-pack.ts` from the cloned repo root.

Maintainer result for the default pack is 3 PASS, 0 FAIL, 2 SKIP: the full test suite and the optional read-only devnet verify are not run by default. SKIPs are not passes, and your result may differ by environment. Report your first run in [issue #1](https://github.com/fliptrigga13/neuron-authority-layer/issues/1) before changing setup to chase the maintainer result; note retries separately. Include the summary block exactly as printed after redacting secrets and private local paths, the cloned commit, your operating system, your Node version, elapsed time, whether you had prior involvement with this project, and the first step that confused you or "none." If no summary prints, report the last output, exit status if any, and where it stopped. A FAIL or blocked run reported plain helps as much as a pass. Do not round a SKIP up to a PASS.

Full guide: [`docs/EXTERNAL-TESTER.md`](docs/EXTERNAL-TESTER.md). **Do not run the maintainer devnet write-path demo; it is not part of the tester journey.**

---

# Neuron Authority Layer (unofficial yard prototype)

A synthetic yard implementation of a custom signed-policy authority
checker for AI agents, built as a proposed authority layer for
[Neuron Network](https://neuronnetwork.dev/) style agent runtimes:
the model proposes an action, a signed policy bounds what may run,
and a deterministic checker verifies signed policy, capability, and approval proofs before execution.

**Status, plain:** yard prototype only. No Neuron integration, no
mainnet, no money movement, no formal proof, no production or
person-protection claim. It compiles to no Cedar, UCAN, or Biscuit
target. One live-chain surface exists: hash-and-counters anchor pins can be
published to Solana **devnet** (test cluster, no value) via the Memo
program; see `docs/solana-devnet-anchor.md`. One synthetic demo
anchor pin is live on devnet, finalized slot 537593717:
https://explorer.solana.com/tx/vxPwBXCFVHWc6xdkrf63v42qn9xyCFUdPTJu7Ne2S7zvsTXKYPrj4NxoJkXJdh4UEebPnBA79445fyKWXNaLcgW?cluster=devnet
(demo pin proof: `docs/devnet-anchor-proof.json`; devnet data can
be reset, no economic security claim). "Proof-Carrying Authority Compiler" is a research name
for the direction, not a shipped compiler.

## What it does

- Human signs intent and limits once in a signed policy: approvers,
  agent session keys, evidence issuers, rules, forbids, tool registry.
  Effect classification comes from the registry, never the caller label.
- Delegated capability only narrows: actions, amount, recipients,
  expiry, tier ceiling. Widening is refused.
- Risk tiers route actions: read, bounded auto-allow inside caps,
  named-human bound approval, irreversible/person-affecting routing
  with fresh single-use named approval plus signed evidence, and
  halt on unknown.
- Approval tokens bind the exact payload plus a human-readable
  rendering (recipient, amount, mint, effects, args, expiry), so the signature binds the exact payload and rendering; whether the executor runs only that snapshot is an assumed host duty, not proven here. Single named approver only;
  quorum is future work.
- Verdicts emit hash-only signed receipts in a hash chain (non-allow receipt spam is rate-limited; unsigned receipts exist only in the named TEST_ONLY replay mode and verifiers reject them by default).
  Offline log and bundle verifiers check signatures, chain pins,
  state continuity, and, with disclosed payloads, caps, bindings,
  and tier derivation.
- Successor policies must prove state inheritance or an issuer-signed
  reset at construction. Silent fresh state is a construction failure.
- Hostile input discipline: malformed proposals, tokens, clocks,
  stores, and plugin callbacks halt or return not-ok, never throw
  through the gate.

## Autonomous mode (v2): zero human per action, inside a signed budget

Human signs policy and an autonomous envelope once. Then the machine
runs alone inside a signed risk budget: deterministic auto-tiering,
cumulative risk debit with time decay (clock rollback never refills),
anomaly halt with signed reset, dry-run simulation with labelled
divergence, policy-diff widening only with issuer-signed ack, immediate
signed revocation, delegation that only narrows and shares one ledger
(no double-spend), receipt anchor pins with pruning, single-use
executor-snapshot-bound tokens, and a complete-mediation gateway
reference (in-process only; real mediation needs host isolation).

Tier 3, irreversible or person-affecting, has no auto path at any
budget: named human approval bound to the exact payload, always.
Exceptions, human returns for: halt reset, envelope expiry renewal, widening ack, revocation/pause, clock recovery, capability/evidence issuance,
anchor/prune duties. Everything else inside budget needs no human.

Persistent signed ledger: restart does not refill budget or clear
halt/revocation. Host must share one gate store and one engine store;
separate engine partitions double the budget (proven, documented).

## Gateway + approver flow

Agent submits to the gateway; auto-allow executes inside it, the
execution token never leaves the process. Tier 2/3 escalations queue
as pending approvals. A named approver fetches the exact rendering
with signed fetch-auth, signs the gateway challenge locally (CLI
prints rendering verbatim, hash-suffix confirmation, no --yes), and
finalize re-runs the full gate synchronously. Signed deny tombstones
the exact payload. Hash-bound approver receipts cross-link gate/auto
receipts. Localhost HTTP adapter only, in-memory pending store
(restart expires pendings and loses deny tombstones/receipt chain),
status by pendingId capability, single approver, no quorum/TLS/push.
See `docs/gateway-approver.md`.

## Run it

Node 22.18+ within the 22 line, or 23.6+ (`node --version`).
Node 23.0 to 23.5 cannot start the pack. Zero dependencies,
TypeScript via native type stripping.

```sh
npm test          # 296 tests
node scripts/tester-pack.ts  # external tester pack, offline (docs/EXTERNAL-TESTER.md)
node scripts/devnet-anchor.ts  # maintainer write-path devnet demo, not the tester journey (docs/EXTERNAL-TESTER.md)
node src/cli.ts   # synthetic end-to-end demo
node scripts/approver-demo.ts  # gateway approver queue demo
```

## Proof state

296 tests: 94 base checker, 10 Solana devnet anchor, 64 autonomous-mode build rounds,
73 reverse-audit adversarial probes (24 breaks found and fixed across
three audit passes), 18 Gemini-audit and 19 Gemini phone-audit /
reverse-audit regressions, 11 gateway approver flow tests, plus 7
external tester-pack logic tests.
(In a tree without .github/workflows/ci.yml the CI byte-equality test
skips: 295 pass, 1 skipped.) Three identical runs, offline socket
block via `scripts/offline-guard.mjs`. CI workflow (read-only
permissions, SHA-pinned actions) is on GitHub as an exact copy of
docs/ci-workflow.yml; GitHub Actions ran green on main on
2026-12-28; CI is a check, not a security audit.

External Gemini audit points (its v1 kit; this repo was UNKNOWN to it)
verified against this code: receipt replay binding, Ed25519 algorithm
pinning (no `alg` field accepted), presenter-proof caller identity,
and TOCTOU snapshot/executor binding already held. Proven gaps fixed
in v0.7.1: CI workflow prepared (push pending workflow-scope token); canonical form refuses non-NFC, CR, lone
surrogates, non-integers; strict JSON intake refuses duplicate keys. v0.7.2: deepFreeze traverses symbol and non-enumerable keys, frozen-parent children, and cycles; accessors fail closed without invocation; plain non-proxy data only, internal-slot types refused atomically. Phone-audit follow-up (v0.7.3): strict JSON refuses unsafe integers, -0, DEL, and __proto__ keys with sticky-regex literal scanning and a node bound; both file stores get PID-liveness locks, loadedRaw CAS, strict/half-signed envelope refusal, legacy shape validation, empty-file refusal, and fsync-before/after rename; helper getters fail closed on corrupt stores; offline guard blocks Socket/tls/dgram/http2/dns.promises/Resolver/WebSocket/worker/listen and child_process except guarded node re-spawn (shell/inspect refused). A reverse audit of those phone fixes caught and fixed a deepFreeze regression against v0.7.2, guard shell/NODE_OPTIONS/Resolver bypasses, and empty-file reset before release. v0.7.4: Gemini fixes-pack audit proved deepFreeze
accepted Array subclasses; a dedicated reverse-audit node then proved
the same class worse in siblings — snapshotFreeze/canonicalJson called
v.map on unvalidated arrays (subclass map/includes lies widened signed
read-only authority to pay/send; signature binding lie; hole collision
[,]==[]; getter invocation during hashing). One plain-array fence
(plainArrayValues: exact Array.prototype, own keys = length+indices,
data descriptors by index loop, sparse length budgeted) now guards
deepFreeze, canonicalJson, snapshotFreeze, and raw-map entry points
(verify log/disclosed/spendEvents, buildBatch, chain/evidence hashes);
strictKeys refuses class instances and accessor fields. v0.7.5: Gemini
verified both v0.7.4 fixes closed, zero proven breaks, one observed
throw-vs-verdict gap (verifyApprovalLog disclosedPayloads plainArrayValues
unguarded; outer catch failed closed but reset head/counts/pinChecked).
Guarded with specific problem + regression. A dedicated reverse-audit
node then ran 3 passes on adjacent throws (160+ probes) and proved the
same class in leaf verdict helpers lacking their callers' outer catch:
strictKeys proxy traps (checkEvidence/signedEnvelopeProblem/
policyStateShapeProblem), validateNeuronReceipt getter reads,
capabilityCovers/isNarrowing includes-lies and malformed maxAmount,
checkReceiptProof throws, verifyAutonomousReceipts escapes,
classifyAutoTier/debitMilliFor/diff*/windowSum malformed throws,
installEnvelope null escape, simulate subclass projection. All fixed
fail-closed with regressions; verdict-quality minors fixed too
(verifyBundle/verifyApprovalLog specific problems, gate certificateHash
guard so unhashable certs still commit a signed receipt, compilePolicy
PolicyError on float ages, plainArrayValues length budget before the
descriptor loop).
v0.7.6: Gemini verified v0.7.5 zero proven breaks; two observed minors
fixed — pruned-list string checks computed once per receipt, and every
plainArrayValues caller now passes a length budget (10k intake, 1M
log/state refusal bound). Reverse audit (3 passes) then proved scale
ceilings the bounds do not cure: buildBatch spread RangeError ~200k
(fixed, loops + incremental hash), pruned-spend indexOf/splice quadratic
(fixed, one filter rebuild), capability subset includes quadratic
(fixed, Set). Remaining observes, honest: receipt/initial-state/bundle
snapshot intake budget rejects very large pruned lists (~4.1k hashes),
checkpoints (~5k retained calls), autonomous logs (few hundred
receipts); canonical stateHash and state-file node budgets cap tracked
state well under 1M entries; per-receipt stateHash recompute is
lifetime-quadratic. 1M is a refusal bound, not a supported segment
size; segment rotation/incremental accumulator is future work.
v0.7.7: Gemini verified v0.7.6 zero proven breaks; two observed minors
fixed — duplicate untracked pruned-spend commitments log one problem
per occurrence, and buildBatch refuses non-safe-integer receipt
timestamps before hashing (NaN startedAt no longer leaves firstAt at
Infinity). Reverse audit (3 passes) on adjacent duplicate-logging and
numeric-input paths; findings in `REVERSE-AUDIT.md`.
Trust boundaries: `THREAT_MODEL.md`.
That is determinism evidence on synthetic cases, not battle proof,
not independent verification of this final build, and not a security
guarantee. See `REVERSE-AUDIT.md` for the audit summary and
`README-yard.md` for the full architecture, assumptions inventory,
and claim fences.

## Assumptions, not proven

Complete mediation (every tool path goes through the gate), host
trust, registry honesty, key custody, pin distribution, approver
comprehension, clock, and store durability are assumed, not proven.
Tier 1 bounded auto-allow can move money inside caps without a human;
caps are the only fence there. Hash-only receipts cannot recheck caps
or bindings without disclosed payloads, and hashes of low-entropy
values are dictionary-checkable.

## Where this goes

Next real step is a live integration pilot with a runtime partner:
plugin hook semantics, receipt posting path, allowance read access,
approver channel, testnet endpoint, and written terms. Until then
this stays a yard prototype with honest limits.

## License

MIT. Copyright (c) 2026 Lauren Flipo.
