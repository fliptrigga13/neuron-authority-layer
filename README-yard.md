# Custom signed-policy authority checker — synthetic yard (final fix build)

Synthetic yard build, 2026-12-26. No live chain, no money, no sends,
no real secrets. TEST keys only, generated in-process and
discarded.

**Name fence.** "Proof-Carrying Authority Compiler" is a research name
only. This artefact is a custom signed-policy authority checker with
attenuated capabilities and salted-commitment hash-only signed receipts.
It compiles to no Cedar, UCAN, Biscuit, Solana, or x402 target, and it
integrates with no live Neuron system. Package name is
`neuron-authority-checker-yard` (the `-yard` suffix stays until a real
integration exists).

This build fixes reverse-audit pass 1 P0 items, verifier breaks L1-L7,
and reverse-audit pass 2 seam breaks M1-M3 plus its residuals, on top of
round 3 (B1-B18, K1-K9 regressions retained). See REVERSE-AUDIT.md for
the fix map, including reverse-audit pass 3 N1/N2 fixes. It does not claim independent verification: a further reverse audit must re-attack these fixes, and the gate/verifier share a decision
core (consistency check, not independence).

## Architecture

One deterministic checker sits between an agent's proposed tool call and
any executor. Nothing executes except the frozen proposal snapshot the
gate allowed — and complete mediation is assumed, not proven (below).

- **Signed policy + tool registry** (`src/policy.ts`). The issuer signs a
  policy naming approvers, registered agent session keys, evidence
  issuers, a checker key, rules, forbids, a tool registry, and an
  optional mint label/decimals registry (WYSIWYS human units). Effect
  classification is derived from the registry, never the caller label.
  Policy widening (including effect-set removal and mint label/decimals
  changes) needs an issuer-signed acknowledgement naming the exact
  widening list. The issuer signing its own widening ack prevents
  accidents and subordinate tampering; it does not prevent issuer abuse
  or issuer-key theft. No quorum, no transparency log, no external
  witness exists. Registry classification is unaudited human judgement;
  narrower-than-rule tool effects and several footguns compile with
  warnings only.
- **Construction is a proof obligation** (`src/gate.ts`). Opts are
  snapshot-copied by descriptor (accessor/unknown options, including the
  removed `allowUnsignedReplay` flag, are construction errors); key
  material is cloned and store methods are captured bound at
  construction, so mutating opts, caller key objects, or swapping
  `store.transact`/`snapshot`/`inheritState`/`listPartitions`/
  `claimSuccessor` after construction has no effect. The `now` closure
  itself is host code and remains host-trusted. `sessionExclusive`
  without a session is a construction error (L5). Construction never
  initializes a policy partition: the signed genesis marker is created
  by the first committed decision/admin success, so mere construction
  (health check, demo, config test) manufactures no predecessor proof.
  Opening proofs, exactly one of:
  - *Inheritance*: successor names `predecessorPolicyHash` (must equal
    `supersedesHash` when declared); the predecessor partition must
    carry a valid signed genesis marker naming the predecessor policy
    hash, must have no pending unsignalled clock-recovery/pruning
    state, and must not already be claimed by a different successor.
    Inheritance atomically claims and seals the predecessor: fork
    successors refuse, and predecessor evaluate halts
    (`policy_superseded`) and admin refuses (archival `prune_receipts`
    only). Reconstruction of the same successor is idempotent.
  - *Signed reset*: issuer `successorResetAck` naming predecessor and
    successor; also claims and seals the predecessor (single successor
    claim), so reset-plus-inherit forks refuse.
  - *Fresh start*: with no predecessor named, if another policy
    partition with real (genesis) state exists in the store and this
    partition is not already proven, construction fails unless an
    issuer-signed `freshStartAck` naming this policy is presented. A
    fresh-compile rotation that omits `supersedesHash` therefore fails
    construction instead of silently dropping pause/revocation/spend/
    nonces. The first policy in an empty store and reconstruction of an
    already-proven partition need no ack.
  Missing, wrong, late, stray-empty, pending, or forked predecessor
  state is a construction failure — never silent fresh state. Rotation
  procedure: flush pending predecessor signals with one predecessor
  decision, open the successor (which seals the predecessor), re-mint
  capabilities, redistribute pins.
- **Unsigned replay** exists only as
  `ApprovalGate.forUnsignedReplay_TEST_ONLY`, a clearly named test-only
  constructor. Its receipts are marked `unsigned-test` with an empty
  signature, and both verifiers reject them by default
  (`allowUnsignedTestReceipts` pin opts in explicitly). The plugin
  handler/plugin refuse an unsigned TEST_ONLY gate at construction.
  Synthetic halt receipts that cannot be signed (checker key invalid,
  refusal rate limit) are marked `unsigned-halt`, are never committed
  to the log, and verifiers reject them always. `receiptMark: "signed"`
  appears only when a checker signature is actually present.
- **Presenter-bound attenuated capability.** Capabilities only narrow.
  The leaf holder must be the presenting agent, proven by a presenter
  proof signed by the registered agent session key over action hash,
  callId, capability chain hash, policy hash, nonce, and expiry.
- **Tier routing.** Tier 0 read, Tier 1 bounded auto-allow (money can
  move at Tier 1 without a human; caps are the only fence — say this in
  every buyer conversation), Tier 2 named-human bound approval +
  certificate, Tier 3 irreversible/person-affecting routing (exact-tier
  fresh named approval + required signed evidence), Tier 4 halt on
  unknown. Tier 3 routing is a mechanism inside this harness; it is not
  a real-world person-protection or Article-Zero-compliance claim.
  Exact tier/window/burn/call-rate rules are in "Decision spec" below.
- **Approver WYSIWYS.** The approval token (v4) carries a canonical,
  hard-capped (<= 6000 chars total, truncation suffix included)
  human-readable rendering and its hash; the payload hash line sits
  before every truncatable arg line, so truncation can never cut it
  off (RA pass3 N2, regression-tested at max-size args);
  the approver signature covers both, and the gate recomputes the
  rendering from the exact proposal/presentation and refuses any
  mismatch (`approval_rendering`). The rendering names the approver and
  policy hash; shows tool/action/effects; recipient with codepoints and
  a non-ASCII/confusable (homoglyph) warning when present; literal
  `"none"` distinguished from absent recipient/amount/mint; amount in
  base units plus human units and the signed mint label/decimals (or
  "human value UNKNOWN" when the mint has no signed registry entry);
  evidence kind:hash lines; capability chain hash and leaf tier
  ceiling; args truncated per-arg with length+hash, at most 32 arg
  lines, plus a hash of the full args; expiry and payload hash. An
  approver UI must show `approvalRenderingFor(...)` verbatim before
  signing. Limits, plain: this proves the signed rendering matches the
  payload; it cannot prove a human read it, understood it, was
  uncoerced, or held the key personally. Signature is not informed
  consent. **Single named approver only; quorum is future work, not
  implemented.**
- **Salted hash-only receipts + disclosed audit payloads**
  (`src/neuron.ts`, `src/verify.ts`). Default receipts (v3) embed
  commitments only: no plaintext proposal, args, recipient, amount,
  mint, capability chain, token, certificate, evidence, or presenter
  proof, and refusal reasons carry no policy limits, forbid id/text,
  capability ids, or evidence detail (`reasonCode` is the signal).
  Amount/recipient/mint/spend/burn/call commitments are salted with a
  per-policy secret held by the checker (derived from the checker
  private key + policy hash) and disclosed only inside an opted-in
  audit payload/bundle or an explicit salt pin, so a receipt alone does
  not dictionary-reveal those values; a salt holder can
  dictionary-check again, by design of disclosure. Metadata still
  visible: agent/call/tool/action/effect, verdict/tier/reason,
  approver name, timestamps, paused/revoked snapshot — a behavioural
  fingerprint. `GateResult.auditPayload` (plaintext + salt) is absent
  by default and present only with `includeAuditPayload: true`;
  `proposalSnapshot`/`escalation.proposal` are in-memory operational
  fields and must not be logged. Plaintext bundles require
  `makeBundle({ disclosePlaintext: true })`, embed a plaintext warning
  and the commitment salt, and a bundle without the warning or salt
  does not verify. **Tradeoff:** a hash-only log verifies checker
  signatures, chain/head pin, state-commitment continuity, and
  burn/replay commitments (initial-state/disclosed verification needs
  the salt); it cannot recheck caps, allowlists, forbids,
  token/capability/evidence bindings, or tier derivation. That second
  line needs the disclosed payload per decision.
- **Shared decision core** (`src/decision.ts`). Gate and verifier call
  the same tier/burn/window functions, so genuine disclosed logs verify
  by construction. Honest fence: shared code is a consistency check,
  not independent verification; a bug there is common-mode. The
  Decision spec below is the written spec a second implementation
  would be built from; a seeded differential test checks decision.ts
  against an independent in-test implementation of that spec.
- **Admin, revocation, clock.** Signed admin only. Admin windows decide
  at monotonic logical time `max(now, highWaterMs, recoveryFloorMs)`,
  so clock rollback cannot resurrect an expired admin doc (L3). A
  runtime-revoked approver loses admin authority as well as
  token/evidence authority (L4). Revoking a nonexistent approver name
  is refused (typo/pre-revoke). Revocation matrix: approvers — policy
  flag + runtime revoke (token, evidence, admin all checked);
  capabilities — policy list + runtime revoke; agents, evidence
  issuers, checker key, issuer — no runtime revocation, only a
  successor policy (which must prove inheritance/reset/fresh-start).
  Future-clock poisoning is bounded per step: a raw clock more than
  `maxFutureSkewMs` (default 1h) ahead of the high-water mark halts
  (`clock_future_skew`) without advancing it. A stepwise ratchet inside
  the bound can still push decision time forward; the defence is
  retention, below. Recovery is an issuer-signed `clock_recovery`
  admin doc setting the high-water mark and raising the recovery floor
  to the target; a target below the floor is refused; recovery is
  signalled in the next receipt. Advancing the floor is the dangerous
  step (RA pass3 N1): `clock_checkpoint` always requires a dual
  issuer + named-approver co-signature over the explicit floor target
  plus the exact `CLOCK_FLOOR_WARNING_ACK` (permanent floor, possible
  prune/refill, independent time source, not automated); an
  issuer-only checkpoint — including any automation reading the host
  clock — is refused, so a checkpoint signed during clock poison
  cannot floor logical time, prune spend, refill caps, or block
  recovery. A `clock_recovery` target advancing the floor by more
  than `maxFutureSkewMs` requires the same dual signature + ack, so
  recovery is not a checkpoint substitute at a poisoned time.
  Regression-tested: stepwise ratchet +25h, issuer checkpoint at the
  poisoned time refused, recovery to real time still works, period
  cap does not refill. Residual, plain: dual signers who both trust a
  poisoned host clock, or a deliberate issuer stepping recovery in
  <= skew increments, can still floor time — issuer is root trust and
  the independent-source duty is operational, not proven. Caps, windows,
  and expiry decide at monotonic logical time; spend events at
  poisoned future times still count in windows (no upper bound).
  Tradeoff: a gate idle longer than the skew bound needs a recovery doc
  (or a larger configured bound) before deciding again. Throwing/
  non-integer/string clocks halt (`clock_invalid`); there is no silent
  `Date.now` fallback.
- **State retention / pruning (M1 rule).** Pruning retention is bounded
  by the recovery floor, never by decision time, so a ratchet plus
  pruning plus recovery cannot refill caps or resurrect burned nonces:
  spend events prune only when `at <= floor - maxWindow`; approval/
  cert/presenter nonces prune only when
  `burnedAt + approvalMaxAgeMs < floor`; admin nonces and call ids are
  never time-pruned (policy-lifetime retention, inherited by
  successors). The floor starts at policy issuance and advances only by
  a dual-signed `clock_checkpoint` or a `clock_recovery` (dual-signed
  when it advances the floor by more than `maxFutureSkewMs`), so until
  a dual checkpoint lands, effectively nothing prunes. Pruned
  commitments are signalled in the next receipt so verifiers stay in
  sync. Receipts
  prune only via issuer-signed `prune_receipts` through a checkpoint
  head hash; the host must first archive `exportCheckpoint()` (head pin
  + initial state incl. salt) and the pruned segment, and suffix logs
  verify against that archived pin/state. Intake strings are
  size-bounded (64k per string, 256k total).
- **Growth bounds, with numbers (measured synthetic, this VM).**
  Non-allow (refuse/escalate/halt) receipts are rate-limited to
  `maxNonAllowReceiptsPerHour` (default 1000) per rolling logical hour;
  beyond it evaluate halts with an uncommitted `unsigned-halt` receipt
  (`refusal_rate_limited`). A refusal receipt is ~1.6 KB, so default
  refusal-receipt growth is at most ~1.6 MB per logical hour. Allow
  receipts (~1.6 KB) grow until issuer receipt pruning; allows are
  call-capped per action (Decision spec). Retained state is NOT
  bounded by a constant: call ids, admin nonces, and (until a dual
  checkpoint) spend/nonce records are retained for the policy lifetime
  and inherited. Measured state JSON is ~296 bytes per retained call
  (call + presenter nonce + spend event, hex64 agent ids) and evaluate
  is O(n) in retained calls (state clone + salted state hash every
  decision): ~0.9 s at 10k retained calls and ~1.8 s at 50k on this VM,
  O(n^2) over policy life. Canonical-JSON node cap (1,000,000) is a
  hard cliff at roughly 200k retained allows (arithmetic estimate:
  ~5 state-hash nodes per allow), after which decisions halt. There is
  no incremental state hash and no performance claim; a real deployment
  needs one, plus a call-id epoch/expiry design. Policy expiry ends
  growth only if the host actually rotates and archives.
- **Hostile-input discipline.** One safe `errorText` helper (descriptor
  read, never invokes a getter, bounded) is the only error-text path in
  `src/`; a grep gate in the tests keeps dot-message dereferences out.
  Hostile throwables in plugin callbacks, store transactions, verifier
  pins, and malformed `initialState` halt/return not-ok, never throw
  (L1/L6/L7). Plugin callbacks observe a committed decision once; they
  cannot veto or retry it.
- **Atomic store** (`src/store.ts`). Single-use, sliding spend, pause,
  revocation, receipt chain, genesis/claim/seal, refusal window, and
  the monotonic high-water/floor commit in one transaction. The store
  contract includes `listPartitions`/`claimSuccessor` for successor
  fencing. In-memory is single-process unless shared. The file store is
  a one-host yard proof (lock file, optional signed state); signed
  state detects tampering (gate construction on tampered state fails
  closed), it does not stop file deletion (deletion resets unless the
  host pins existence).

## Decision spec (precise; differential-tested)

Tier derivation (`deriveTier`), in order. Effects are the signed
registry effects for the tool. `ceiling` is the leaf capability
`tierCeiling`; a valid capability always carries 0|1|2, and **undefined
ceiling grants nothing** (fail closed).

1. Tier 3 if effects include `irreversible_person`, or the proposal or
   registry marks `irreversibleOnPerson`.
2. Else Tier 2 if effects include any of `external_send`,
   `data_release`, `permission_change`.
3. Else if effects are exactly `[read]`: Tier 0 iff a capability is
   present, covers the action, and `ceiling !== undefined &&
   ceiling >= 0`; or no capability is present and the signed policy
   sets `allowReadWithoutCapability`. Otherwise Tier 2.
4. Else Tier 1 iff all of: amount is absent, zero, or
   `<= askFirstAbove` (or no `askFirstAbove`); capability present and
   covering; `ceiling !== undefined && ceiling >= 1`; rule
   `autoTierCeiling >= 1`. Otherwise Tier 2.

Window rule (`windowSum`/`windowCount`): an event counts iff
`event.at > effectiveNow - seconds*1000` (strict; the exact boundary
instant is excluded). There is no upper bound: future-dated events
count. `effectiveNow` is monotonic logical time
`max(rawNow, highWaterMs, recoveryFloorMs)`. Period/global caps refuse
when `windowSum + amount > limit` (positive amounts only). Call cap
refuses when `windowCount + 1 > limit`.

Call-rate rule (`callCapFor`): explicit `maxCallsPerPeriod` applies
over `periodSeconds`. Otherwise a default cap of 100 allows per
`periodSeconds ?? 3600` seconds applies to every amount, including
positive amounts inside a spend cap and zero/absent amounts. The count
is allows (spend events) for the action in the window; refusals do not
count here (bounded by the refusal-receipt rate limit instead).

Burn rule (`burnPlanForAllow`), on allow only: certificate nonce burns
iff a certificate was presented, at any tier; approval token nonce
burns iff tier >= 2 and a token was presented (at Tier <= 1 a presented
token is validated, not consumed, and the receipt carries no
approver/nonce commitment); presenter nonce and call id always burn.
Gate commit and log-verifier tracking use this same plan.

Prune/recovery rule: see "State retention / pruning" above. Recovery
target must be >= recovery floor; recovery raises the floor to the
target; decision time is floored by the recovery floor.

## Run it

```sh
node src/cli.ts   # synthetic end-to-end demo
npm test          # builder tests (94)
```

Node 22+, TypeScript via native type stripping, zero dependencies.

## Assumptions inventory (each load-bearing, none discharged)

1. **Complete mediation**: every tool path goes through the gate and the
   executor runs the frozen snapshot, never the original. If the host
   hook is allow/deny-only and cannot substitute args, TOCTOU returns.
   Direct tool invocation, a second gateway without the plugin, or an
   adapter flattening nested args bypasses the checker entirely.
2. **Host trust**: same-process code can build its own gates/policies/
   stores with chosen keys. Session-key mode: any in-process caller can
   propose as the session agent. The `now` closure is host code.
3. **Registry honesty**: initial effect classification is human review.
   Under-tiering at registration defeats Tier 3 silently. No registry
   review process, second signer, classification test suite, or audit
   exists; warnings compile anyway.
4. **Key custody**: generation, storage, rotation, and theft response
   for issuer/approver/agent/checker/evidence/state keys are out of
   scope. Private keys are hex strings in process memory (yard only).
   Checker-key compromise plus re-signed receipts defeats the log second
   line and reveals the commitment salt; issuer compromise is total
   (widen, revoke, reset, fresh-start, clock). Issuer loss means no
   rotation/recovery/unpause ever; policy expiry is the only exit.
5. **Approver honesty + comprehension**: signature = named human
   approval is assumed. WYSIWYS binds the rendering; no approver UI,
   channel/origin binding, quorum, cooling-off, or coercion defence
   exists. A fake approval UI that obtains a signature obtains a valid
   token.
6. **Pin distribution**: issuer/policy/checker/head/initial-state/salt
   pins must arrive authentically. Undesigned; whoever supplies pins
   defines truth. Salt disclosure is audit-bundle disclosure.
7. **Clock**: host clock, bounded by high-water mark + future-skew halt
   + floor-bounded pruning/recovery. A within-bound poison still shifts
   decision time until recovery. Checkpointing is a manual dual-signed
   duty against an independent time source, never automated from the
   host clock (issuer-only checkpointing is refused in code); dual
   signers trusting a poisoned clock can still floor time.
8. **Store**: atomicity/durability of the host store, single-host file
   lock (stale-steal race remains inspection-level), deletion = reset,
   multi-process = bring a real DB. Retention is policy-lifetime for
   call ids/admin nonces and floor-bounded for spend/nonces; evaluate
   cost is O(retained calls) with a canonical-hash cliff (numbers
   above). No degraded mode: every halt is fail-closed and
   issuer-recovery-dependent.
9. **Neuron substrate**: devnet/docs behaviour is unproven. No Neuron
   integration, SDK, testnet, receipt-schema byte-compatibility, or
   allowance semantics have been observed. runtime partner terms are pending;
   written terms + SDK/testnet/receipt schema come before any further
   Neuron-specific build, or the frame pivots generic.
10. **Policy correctness**: a wrong policy faithfully enforced still
    harms. Compiler warnings compile anyway in several footgun cases.
11. **Executor honesty after allow**: allow is advisory to the host;
    nothing binds an executor receipt back to the snapshot live.
12. **Single-policy world**: fork choice across stores, current-policy
    pinning, widening-ack/reset-ack single-use across stores, and
    predecessor shutdown outside this store are host duties. Inside one
    store, successor claim/seal fences forks and concurrent
    predecessors.
13. **Incident response**: no runbook exists for key theft (any class),
    clock poison, state deletion, pin compromise, approver coercion, or
    registry misclassification discovered after Tier 3 allows. Agent,
    evidence-issuer, checker, and issuer revocation are successor-only.

## Claim fences

Reverse-audit pass 1 section 9 wording, verbatim (pre-fix baseline; the
breaks it names are addressed in this build, which pass 3 must
re-attack before any stronger wording):

ALLOWED (verbatim-safe):
"Synthetic yard implementation of a signed-policy authority checker with
attenuated capabilities, presenter-bound proofs, tiered approval
(Tier 3 = fresh single-use named-approver signature bound to exact
payload), signed receipts, and pinned offline log/bundle verification.
66 builder tests pass; rounds 1-2 adversarial breaks (B1-B18, K1-K9)
held under round-3 re-attack (34/50 probes clean, 7 breaks, 9 observes —
breaks are host-configuration, revocation-admin, clock-admin, and
error-path edges, incl. silent successor-state fail-open L2). No Neuron
integration, no live chain, no money, no formal proof, no production or
person-protection claim. Complete mediation, registry honesty, key
custody, pin distribution, and approver comprehension are assumed, not
proven."

NOT ALLOWED:
- "Proof-Carrying Authority Compiler" without "yard prototype, custom
  format, compiles to no external target" in the same breath.
- "Verified / independently verified / battle-proof / foolproof."
- "Neuron integration / built on Neuron / Solana-anchored" (nothing is).
- "Article Zero compliant / protects people / safe for irreversible
  actions" for any real deployment.
- Break-count trend or pass-rate as security evidence.
- "No silent widening / revocation / fail-closed" unqualified.
- "Policy rotation typo cannot drop state" unqualified: the proven
  statement is the construction proof obligation above, inside one
  store, with genesis/claim/seal fencing.
- "Clock recovery cannot refill caps / nonces stay burned" unqualified:
  the proven statement is floor-bounded retention + monotonic logical
  time + policy-lifetime admin/call retention, regression-tested
  against the ratchet chain.
- "Bounded state growth" unqualified: retention is policy-lifetime /
  floor-bounded and evaluate cost is O(retained calls); use the numbers
  above.
- "Hash-only" implying private amounts/recipients: commitments are
  salted, metadata is plaintext, and a salt holder can dictionary-check.
- "WYSIWYS" implying informed human consent.
- Market/revenue/moat statements as findings; label hypothesis.
- ms/verdict performance claims; "offline verifier needs no trust"
  (pins, including salt for disclosed/initial verification).

Updated allowed wording for this build, no stronger than the above:
"Synthetic yard implementation of a custom signed-policy authority
checker with attenuated capabilities, presenter-bound proofs, tiered
approval with mechanically WYSIWYS-bound single-approver tokens
(signature binds the rendering; it does not prove a human read,
understood, or was uncoerced), salted-commitment hash-only signed
receipts whose metadata is plaintext and whose salt holder can
dictionary-check amounts/recipients, disclosed-payload bundle/log
verification (shared decision core: consistency check, not independent
verification), and construction-proven successor inheritance, signed
reset, or signed fresh-start inside one store with genesis/claim/seal
fencing. Clock ratchet plus pruning plus issuer recovery, and ratchet
plus an issuer checkpoint signed at the poisoned time (refused:
checkpointing requires a dual issuer+approver co-signature with
explicit floor value and warning ack, never automated from the host
clock), are regression-tested not to refill caps or resurrect burned
admin nonces under floor-bounded retention and monotonic logical
time; the WYSIWYS rendering hard-caps at 6000 chars with the payload
hash line always present. 94 builder tests pass, including
regressions for rounds 1-3 breaks, reverse-audit pass 1 P0/L1-L7,
pass 2 M1-M3 plus residuals, and pass 3 N1/N2; a further reverse
audit must re-attack these fixes before any stronger wording. No
Neuron integration, no live chain, no money, no formal proof, no
production or person-protection claim.
Complete mediation, registry honesty, key custody, pin distribution,
approver comprehension, host trust, clock, and store assumptions are
assumed, not proven."
