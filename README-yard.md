# Custom signed-policy authority checker — synthetic yard (final fix build)

Synthetic yard build, 2026-12-26. No live chain, no money, no sends, no
public push, no real secrets. TEST keys only, generated in-process and
discarded.

**Name fence.** "Proof-Carrying Authority Compiler" is a research name
only. This artefact is a custom signed-policy authority checker with
attenuated capabilities and salted-commitment hash-only signed receipts.
It compiles to no Cedar, UCAN, Biscuit, Solana, or x402 target, and it
integrates with no live Neuron system. Package name is
`neuron-authority-checker-yard` (the `-yard` suffix stays until a real
integration exists).

This build fixes reverse-audit pass 1 P0 items, verifier breaks L1-L7,
reverse-audit pass 2 seam breaks M1-M3 plus its residuals, and the
autonomous-mode reverse-audit pass 1 + pass 2 + pass 3 breaks
(registry-union Tier 3 fence, approver/gate revocation of pending
tokens, delegation baseline inheritance, resume/checkpoint/verifier
binding, bare-constructor policy diff, ledger-identity-bound
execution tokens, child clock-skew/TTL root bound, simulation
gate-admin projection, checkpoint field grammar), on top of round 3
(B1-B18, K1-K9 regressions retained). See BUILD-REPORT.md and
REVERSE-AUDIT.md for the fix map. It does not claim independent
verification: the gate/verifier share a decision core (consistency
check, not independence), and three reverse-audit passes are
evidence of attacks survived, not a proof.

## Architecture

One deterministic checker sits between an agent's proposed tool call and
any executor. Nothing executes except the frozen proposal snapshot the
gate allowed — and complete mediation is assumed, not proven (below).

- **Signed policy + tool registry** (`src/policy.ts`). The issuer signs a
  policy naming approvers, registered agent session keys, evidence
  issuers, a checker key, rules, forbids, a tool registry, and an
  optional mint label/decimals registry (WYSIWYS human units). Effect
  classification is derived from the signed registry (autonomous mode unions registry and rule effects); a caller irreversible-on-person label can only raise an action to Tier 3, never lower it.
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
  callId, capability chain hash, policy hash, nonce, and expiry. In
  session-key mode the gate mints the proof from a gate-held session
  key; it then shows gate session, not agent possession.
- **Tier routing.** Tier 0 read, Tier 1 bounded auto-allow (Tier 1 can
  move money without a human per action inside signed policy,
  capability, presenter proof, allowlists, and caps), Tier 2
  named-human bound approval + certificate, or autonomous auto-allow at
  envelope ceiling 2 on the README first-screen routes, Tier 3
  irreversible-on-person routing (exact-tier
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

## Autonomous mode (v2 Round 3 + reverse-audit pass 1/2/3, `src/autonomous.ts`)

Plain story first. A human signs **once**: one issuer-signed envelope that
says which agent, which actions, how much total risk budget, how fast it
refills, what anomaly patterns halt it, and when it expires. After that
one signature, actions inside the budget run with **no human per
action**. Nobody clicks approve for each call. Exceptions include
missing grant, missing evidence, capability-cover, or ceiling failures on the Tier 2 route, which escalate to a human (invalid capability or evidence material refuses or halts outright), and the escalating exceptions are human touches by design: Tier 3 always needs a
named human; anything above the signed ceiling, outside the envelope
action set, over the per-action debit cap, or past budget exhaustion
escalates to a named human; a velocity/churn/spike anomaly halt needs
a signed halt reset (refusal-burst suspension auto-resumes); envelope
expiry needs a human-signed renewal envelope; any widening (envelope
or policy) needs a signed widening ack; revocation, gate pause, and
approver/capability revocation are signed human admin acts; clock
poison recovery is an issuer-signed clock recovery doc; capabilities
and evidence are minted/issued and renewed by their signers; anchor
pins and pruning are host duties. Inside those fences, no per-action
human. The budget is the leash:
every auto action debits it (bigger tier, bigger amount, new recipient =
bigger debit), refill is slow and capped, and when the budget is spent
the system escalates instead of allowing.

What auto can do, inside that signed budget: Tier 0 reads, Tier 1 bounded
actions (small payments/writes inside the signed policy caps and an
attenuated capability), and gate-escalation Tier 2 actions (data release,
external send, payments above the ask-first bound) **only** when the
envelope ceiling is 2, the capability leaf also grants Tier 2 and covers
the exact action/recipient/amount, combined period/global/call caps
still hold, and — for amounts above the policy ask-first bound — the
envelope carries the explicit signed `askFirstAutoGranted` grant. The
novel-half route is different: classifier Tier 2 for envelope ceiling
and debit, gate Tier 1 for authority — rule auto-ceiling 1, covering
capability leaf ceiling 1 or 2, presenter proof, allowlists, and gate
caps; the signed per-action maximum, Tier 2 evidence, and combined caps
do not apply to it. Without that
grant, ask-first state blocks the Tier 2 override and a named human is
required. The same fence blocks the override when the escalation is
caused by allowance state (exhausted period/global/call allowance, a
a non-intrinsic policy rule that says never-auto (intrinsic Tier 2 rules carry auto-ceiling 0 by construction and are the exception), capability not covering, missing
evidence): autonomous mode may only replace a missing per-action human
token/certificate, nothing else the human signed into the policy.

**Tier 3 fence (Article Zero):** irreversible-on-person actions have no
auto path at any budget. The envelope compiler rejects
`autoTierCeiling >= 3`, the classifier routes Tier 3 to a named human
before any budget logic, and a named human's bound approval through the
gate is the only way it executes. Unknown tool/effect halts
(`halt_unknown`), never auto. Gate refusals/halts are never overridden;
a presented token/certificate — invalid, malformed, even `null` — is
never ignored.

Layering, stated plain: autonomous mode sits **on top of**
`ApprovalGate`; every gateway call still runs `gate.evaluate` (registry
effects, forbids, caps, capability chain, presenter proof, evidence).
The one gate escalation autonomous mode can convert to an allow is the
Tier 2 missing-human escalation; it can also refuse or escalate gate
allows on envelope, halt, ceiling, and budget fences. A named-human Tier 2/3 approval through the
gateway still works and debits no auto budget.

Mechanisms, each regression-tested in `test/autonomous.test.ts` (Round 1),
`test/autonomous-round2.test.ts` (Round 2),
`test/autonomous-round3.test.ts` (Round 3),
`test/reverse-audit-pass1.test.ts`, and
`test/reverse-audit-pass2.test.ts`:

- **Persistent ledger**: pass an `AutonomousStateStore`
  (`InMemoryAutonomousStore` shared instance, or `FileAutonomousStore`
  with signed state + lock-file serialization). Every mutating op
  reloads if the store counter moved and commits counter+1 in one store
  transaction: restart does **not** refill budget or drop
  halt/revocations/burns, two gateways on one store **share** one ledger
  (never double budget), a successor envelope (higher epoch, policy may
  rotate) **inherits** the ledger instead of refilling — including a
  live halt, a refusal suspension, and child revocations; widening needs
  the bound ack, wrong-hash acks and lower-epoch/different-agent
  successors are refused with the store untouched — and a rolled-back or
  forked store is detected by any gateway that saw the higher counter,
  by `storeCounterPin`, or against an anchor pin's `ledgerCounter`.
  Delegated children and grandchildren resume after restart via
  `resumeDelegatedChild`. **Multi-process (Round 3)**: the file lock is
  never stolen from a live owner pid however old its mtime (a slow
  transaction cannot be raced into a double commit); contention past
  the lock timeout fails closed with no commit attempted; a dead
  owner's lock recovers immediately; a state file that changed
  mid-transaction aborts the commit instead of rolling back the other
  writer; a commit overwritten in the remaining rename race throws so
  no execution token is handed out on a lost commit. Verified with two
  store instances interleaved and with real child processes contending
  on one file. Bare-constructor successor inheritance diffs BOTH
  envelope and policy against the persisted root docs: a widened
  successor policy over an existing ledger is refused without the
  issuer policy widening ack (pass 2; previously host duty only).
  **Fence**: without a store the ledger is in-memory only
  (restart refills, host must singleton); two store partitions for one
  envelope are two budgets (host must singleton partition per
  envelope), though execution tokens bind the persisted ledger
  identity (pass 3) and cannot replay across partitions — including
  twin stores sharing one partition key; a fresh gateway with no pin
  cannot detect a whole-file rollback — the pin must live where the log
  writer cannot rewrite it. Pid reuse can make a dead lock holder look
  alive: recovery then waits for the timeout (fail closed), never
  corrupts.
- **Risk budget with decay**: integer milli-points; debit =
  base(tier) + ceil(amount/unit) points + recipient-novelty. Linear
  refill over monotonic high-water logical time, capped at capacity;
  clock rollback refills nothing and cannot resurrect an expired
  envelope; future-clock poison beyond the signed skew bound halts
  without advancing logical time (display included), and recovery from
  an idle-longer-than-skew halt is an issuer-signed `recoverClock` doc,
  never silent acceptance. A recovery target far in the future refills
  only to capacity and expires envelope/children/tokens — it grants
  nothing beyond the cap, and it does not clear an anomaly halt. Decay
  during a halt is normal capped decay. Debit above the per-action cap
  or above spendable budget escalates, never allows. Sustained auto
  rate is bounded by refill rate plus one capacity burst; slow-drip
  under velocity still dies on budget.
- **Combined caps + universal replay**: engine records spend and
  call/presenter/cert/token burns for **every** gateway allow.
  Period/global/call caps are checked against the union of gate spend
  and engine spend on human, Tier 0/1, and Tier 2 auto paths, so Tier 2
  auto spend cannot be split past a cap by a later human/Tier 1 allow.
  A burned callId/nonce can never allow again through any path
  (Tier 2-auto then Tier 1 re-execution of one callId is refused).
- **Anomaly halt**: velocity burst, recipient churn, and amount spike
  vs rolling median trip a fail-closed halt cleared only by an
  issuer/named-approver signed reset bound to the exact haltId, rate
  limited to 3 signed resets per rolling logical hour — the limit
  persists across restart. Repeated refusals suspend auto mode for one
  refusal window and then auto-resume (liveness: malformed-proposal
  spray cannot permanently DoS auto mode; the suspension holds while
  the spray continues, and a signed reset clears sooner). Reset never
  restores budget/revocations. Human-approved actions do **not** teach
  known-recipient or amount baselines (baseline poisoning fence).
  Delegated children inherit the parent amount-spike baseline (pass 2:
  delegation no longer resets it); known-recipient novelty stays
  per-agent. Window/spend history is retained to a 7-day horizon and
  signed anomaly/policy period windows are compile-capped there, so a
  successor narrowing a fence by lengthening its window still counts
  retained history. Auto-path baseline ramp and recipient aliasing
  remain bounded only by
  budget debit, per-action cap, policy caps, and churn counting exact
  recipient strings — the host must canonicalize recipient identity;
  args-level destination aliasing is executor semantics, not detectable
  here.
- **Simulation**: `simulate()` projects verdicts + budget/anomaly state
  on a cloned ledger without mutating engine/gate/executor state,
  burning nonces, or emitting receipts, and reports the exact budget
  exhaustion index. With presented material per item it also projects
  the **gate** verdict purely (forbids, period/global/call caps,
  capability, presenter, tier, evidence, cert/token binding, replay,
  combined caps, allowance/ask-first fence). Gate pause and
  approver/capability revocation are projected from the gate runtime
  snapshot at simulation start (pass 3: a paused gate or revoked
  approver/capability no longer projects an allow, and escalate
  projections carry their divergence label instead of claiming
  exactness); remaining divergence is labelled per item (gate
  refusal-rate state, admin acts after simulation, cert
  allowanceHash drift, approval rendering, session-minted proof,
  gate clock, delegation sweep projection). Without presented material
  `gateNotSimulated` is true and a projected allow can still be
  gate-refused. Round 3 differential fuzz (3 seeds × 60 random
  proposals, simulated then executed for real) asserts verdict, tier,
  debit, projected budget, and exhaustion index match exactly.
- **Policy/envelope diff**: narrowing auto-accepted; widening (budget,
  ceiling, refill, anomaly fences, actions, expiry, ask-first grant,
  ...) requires an issuer-signed ack bound to old+new policy and
  envelope hashes and the exact widening list.
  `compileAutonomousPolicyUpdate` wraps the existing
  `compilePolicyUpdate`/`diffPolicy`. Installing an envelope whose
  capacity is below live child reservations is refused.
- **Revocation cascade**: issuer-signed revocation of envelope, agent,
  or capability takes effect immediately on every action (human path
  included for agent/capability, so pre-revocation approvals are
  refused) and **cascades to the whole delegation subtree**: revoking a
  parent envelope blocks child/grandchild auto and pending executions;
  revoking a parent agent blocks every path and releases reservations.
  Un-revoke only via a new signed envelope with a higher epoch;
  capability revocations persist; a child bound to a revoked ancestor
  envelope stays dead even after the root recovers under a successor.
  Pending execution tokens bind capability ids, the named approver
  (human path), and the ledger partition: approver revocation, gate
  pause, or capability revocation after allow kills the pending token
  before execution (pass 2). Envelope revocation and anomaly halt kill
  pending AUTO tokens; a pending named-human token still executes
  (human approval is independent of the auto envelope, by design).
- **Delegation attenuation**: sub-agent delegation only narrows share,
  ceiling, expiry, and action set, does not inherit the ask-first
  grant, and is refused while halted or under a revoked
  parent/ancestor. Child shares are reservations in one shared ledger;
  a child sub-delegates **only from its own remaining share**
  (transfer, reserved total unchanged), expiry refunds the delegating
  entry, and `reserved == sum of live shares <= available` is invariant
  under random delegation+spend fuzz. Child gateways cannot install
  envelopes, reset the shared halt, anchor, or prune the log. Resume
  after restart derives child authority from the persisted signed
  delegation doc plus the parent-entry chain (pass 2): rewritten
  entry doc/ancestors/depth in an unsigned store cannot widen it, and
  pre-pass-2 entries cannot resume (re-delegate). A live child is
  bound by the CURRENT root envelope on ceiling, actions, expiry,
  budget/anomaly params, clock-skew bound, and execution-token TTL
  (pass 3): successor narrowing on any of those binds the child and
  its pending tokens immediately. Live and resumed child gateways
  are parity-tested (verdict/debit/share/ceiling identical).
- **Receipt anchor, pruning, offline verifier**: checker-signed anchor
  over receipt-log head + count + budget-state hash + ledger counter.
  `verifyAnchorPin` detects truncation, fork/tamper, stale pins;
  `verifyAutonomousReceipts` recomputes offline the chain,
  signatures, kind/tier/verdict/auto consistency, total debit, and
  (with budget params) exact
  available-after per epoch segment — refill remainder and refill
  points are carried on each receipt, so install segments and admin
  receipts recompute exactly, not approximately. **Pruning (Round 3)**:
  `pruneReceiptsBelowAnchor(pin)` drops receipts strictly below a
  verified anchor pin and keeps a checkpoint (count, head hash, total
  debit, budget available, refill remainder) that the retained log
  chains from; the verifier validates the pruned log from that
  checkpoint against the same pin, and pruning beyond the pin, under
  a forged pin, or under an old pin lacking total-debit/budget binding
  is refused (make a fresh anchor). Pins bind checkpoint total debit
  and budget-available at the pinned count; checkpoint field grammar
  (budget/at/remainder shapes, remainder < 1000 milli-point-ms,
  checkpoint time not after the first retained receipt) is enforced
  by the verifier (pass 3), while a checkpoint budget/time forged
  inside valid ranges with retained receipts remains labelled
  store-trusted — the retained signed receipts and pin totals are
  what verify. Without a pin, without
  budget params, or without expected policy/envelope/budget-state
  hashes, the verifier returns explicit warnings naming what it did
  NOT prove — a checkpoint without a pin is trusted unsigned store
  state. Window arrays and spend events are pruned to the 7-day
  retention horizon (above), not merely their signed windows. **Hard fence, with numbers**: burns (call/presenter/
  cert/token/execution/admin nonces), known recipients, and revocations
  are retained for the ledger lifetime, because pruning a burn reopens
  replay. Each retained burn is one short string in the store file
  (tens of bytes; a million allows ≈ tens of MB of burn strings).
  Receipts are the bulk and are the part pruning bounds: retained
  receipts are only those since the last anchor the host chose to
  prune below. Measured (pass 3, 300 auto reads over 300 s, in-memory
  store): serialized ledger 368,384 bytes = ~1,228 bytes per action
  all-in (receipt + burns + window/spend arrays), and ~25 ms per
  action at that size because each store transaction serializes and
  hashes the whole ledger — per-action cost is O(ledger), so total
  load cost grows quadratically until receipts are pruned below an
  anchor. A million unpruned allows would be ~1.2 GB serialized by
  linear extrapolation of the measured per-action bytes (estimate,
  not a measurement at that scale); anchor/prune cadence is therefore
  a load-bearing host duty, not housekeeping. Anchor cadence is a
  host duty; a pin below the checkpoint can no longer have its head
  re-verified and the verifier says so instead of silently accepting.
  Engine receipts remain a separate log from gate receipts; a Tier 2
  auto allow is a gate escalate receipt plus an engine allow receipt.
- **Executor snapshot binding + gateway**: an allow mints a single-use
  execution token bound to the exact snapshot hash
  (tool+args+recipient+amount+agent+call), envelope/epoch, and expiry.
  The token burn is committed to the store **before** the executor
  runs. `execute()` refuses missing/forged/replayed/expired tokens,
  snapshot mismatch, envelope/delegation expiry after allow, and
  revocation/halt/pause after allow. The executor contract is
  synchronous: a thenable return or a throw is reported as outcome
  UNKNOWN (partial/async execution possible), never as success or as
  proven non-execution, and the token stays burned. If the execute
  burn-commit itself throws, `call()` returns the result plus token
  for exactly-once recovery after restart; the executor never ran.
  If the evaluate commit throws, no token is handed out and nothing
  executed; after restart the budget is intact and a fresh call
  (fresh callId — the gate may have burned its own call state)
  succeeds exactly once (pass 3). Legacy artefacts fail closed:
  pre-pass-3 execution tokens refuse (TTL <= 1h), pre-pass-3 ledgers
  backfill their ledger identity on first restart.
  **Honest fence: this is an in-process
  reference only.** Real complete mediation needs host/process
  isolation so the agent cannot reach the executor, the gate, or
  another gateway except through this path; nothing here proves that,
  and same-process code can still build its own gate/gateway with
  chosen keys (host-trust assumption above).

Honest limits, not hidden: classification unions rule effects into
every tool for an action, so a legitimately broader rule over-tiers
narrower tools and auto escalates where the gate alone would allow
(fail closed; compile-time warning names it; named-human path
unaffected). Envelope parameters are human judgement — a
budget signed too large is a leash too long, and nothing here proves the
actions inside it are wise, correctly classified, or harmless. Registry
honesty, key custody, host trust, complete mediation, recipient
canonicalization, and anchor-pin storage are all load-bearing and
undischarged (assumptions inventory below). Gate/engine clock divergence
is not detectable from inside: the host must share one clock. Simulation
divergence is labelled per item, not zero. The human path bypasses
budget and halt by design (named-human approval is the escalation
path), bounded by combined caps, revocation cascade, and replay burns.

Autonomous claim fences: no "human-free", "safe autonomy", "Article Zero
compliant", or production claim. **Yard prototype only; no Neuron
affiliation or integration, no live chain, no money, no
person-protection claim.**

## Run it

```sh
node src/cli.ts   # synthetic end-to-end demo
npm test          # 268 tests (231 autonomous v2 + 18 Gemini-audit + 19 Gemini phone-audit/reverse regressions)
```

Node 22.18+, TypeScript via native type stripping, zero dependencies.
CI workflow (`.github/workflows/ci.yml`, `permissions: contents: read`,
SHA-pinned actions, no failure-swallowing steps, offline socket block
via `scripts/offline-guard.mjs`) is prepared and regression-tested;
pushing it needs a GitHub token with workflow scope, pending.

## Gemini reverse-audit points applied (v0.7.1)

An external Gemini audit of its own v1 baseline kit (this repo was
UNKNOWN to it) named CI gaps, receipt/canonicalization gaps, and
trust-boundary gaps. Verified against this code: receipt replay
binding (nonce/TTL windows, policy/input digests), algorithm pinning
(Ed25519 only, no `alg` field accepted, domain-separated), caller
identity (presenter proof), and TOCTOU snapshot/executor binding
already held and are now regression-pinned in
`test/gemini-audit.test.ts`. Proven gaps fixed: CI workflow added;
canonical form now refuses non-NFC strings/keys, CR (LF only), lone
surrogates, and non-integer numbers; JSON text intake
(`parseStrictJson`) refuses duplicate keys including escape-equivalent
ones. Canonical key order is UTF-16 code-unit order (JS default);
a second-language verifier must match that, astral keys included.
Trust boundaries and non-goals: see `THREAT_MODEL.md`.

## Gemini phone-audit points applied (v0.7.2)

A second Gemini audit (phone) named intake/store/guard gaps; each is
fixed and pinned by a named regression in
`test/gemini-phone-audit.test.ts` (19 tests):

- `parseStrictJson` refuses unsafe integers (exact BigInt range check,
  no silent rounding), `-0`, DEL (0x7f, raw or escaped; canonical
  strings too), and `__proto__` keys at any depth. Literal scanning
  uses a sticky anchored regex instead of slicing the remainder per
  literal (was O(n^2) CPU on long number arrays).
- `deepFreeze` recurses into children of an already shallow-frozen
  parent, traverses symbol/non-enumerable keys, refuses accessors
  without invoking them and non-plain/internal-slot values atomically
  (v0.7.2 public fix, retained); gate/autonomous receipts are
  deep-frozen clones. `strictKeys` likewise refuses symbol-keyed and
  hidden non-enumerable fields; `parseStrictJson` intake is node-bounded.
- `FileAuthorityStore` reaches parity with `FileAutonomousStore`:
  PID-liveness lock (live owner never stolen on age, dead owner
  recovers, unparseable token falls back to stale-age), `loadedRaw`
  compare-and-swap abort on mid-transaction change, lock+CAS recheck
  before rename, post-rename overwrite detection.
- Both file stores: strict-keys state envelopes (unknown fields are
  unauthenticated and refused), half-signed envelopes refused,
  `signerPublicKeyHex` hex64 / `signatureHex` hex128 enforced in every
  mode, legacy unsigned shapes shape-validated partition by partition
  (bare array/scalar/malformed partition refused), strict policy-state
  schema incl. genesis `signatureHex` hex128. Commits fsync the tmp
  file before rename and the parent directory after it (POSIX;
  directory fsync skipped on win32).
- Helper getters fail closed: gate `receipts`, `allowanceHashFor`, and
  `spendEventsSnapshot` throw on a corrupt/unreadable store instead of
  returning `[]` / zero-hash empty defaults.
- `scripts/offline-guard.mjs` also blocks `net.Socket.prototype.connect`
  (backstop under http/https/tls/http2), `tls.connect`, dgram
  createSocket/send/connect/bind, `http2.connect`, the whole
  `dns.promises` surface, the `WebSocket` constructor, and
  `child_process` (only re-spawning this node binary with the guard
  inherited via `NODE_OPTIONS` stays allowed, for lock-contention
  tests). Stated limit: defense-in-depth for the test process, not a
  sandbox — ESM named-import snapshots of some builtin functions
  cannot be retroactively replaced; prototype/shared-object patches
  are the backstop and real network I/O still needs a socket. CI loads
  the guard into `node --test` directly, never around `npm` (npm spawns
  a shell for scripts, which the guard now blocks).
- CI byte equality: `docs/ci-workflow.yml` and
  `.github/workflows/ci.yml` are asserted byte-identical when the
  latter is present.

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
   multi-process = bring a real DB. Sharing matrix (pass 3, measured):
   shared gate store + separate engine stores = double budget (total
   debit can exceed one capacity; host singleton duty) but approver
   revocation propagates; separate gate stores + shared engine store
   = one budget and combined caps hold, but gate-admin revocation
   does not propagate between gates. Both stores must be shared for
   both properties. Retention is policy-lifetime for
   call ids/admin nonces and floor-bounded for spend/nonces; evaluate
   cost is O(retained calls) with a canonical-hash cliff (numbers
   above). No degraded mode: every halt is fail-closed and
   issuer-recovery-dependent.
9. **Neuron substrate**: devnet/docs behaviour is unproven. No Neuron
   integration, SDK, testnet, receipt-schema byte-compatibility, or
   allowance semantics have been observed. Written terms +
   SDK/testnet/receipt schema come before any further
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
hash line always present. 268 tests (267 pass + 1 CI-workflow skip without .github/workflows/ci.yml), including
regressions for rounds 1-3 breaks, reverse-audit pass 1 P0/L1-L7,
pass 2 M1-M3 plus residuals, pass 3 N1/N2, autonomous-mode
reverse-audit pass 1/2/3, and a seeded differential fuzz (40
sequences x 60 ops) over auto/human/delegate/revoke/halt-reset/
restart/install sequences; a further reverse audit must re-attack
these fixes before any stronger wording. No
Neuron integration, no live chain, no money, no formal proof, no
production or person-protection claim.
Complete mediation, registry honesty, key custody, pin distribution,
approver comprehension, host trust, clock, and store assumptions are
assumed, not proven."
