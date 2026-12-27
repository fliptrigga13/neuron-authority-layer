# REVERSE AUDIT — autonomous authority layer (summary)

This prototype was built in rounds and then attacked by three
independent reverse-audit passes. The builders never verified their
own output: each pass was an adversarial review whose job was to
break the build, fix what broke in `src/`, and leave the probe behind
as a regression test. Each pass fed its intel (including its
unresolved attack surface) into the next. Synthetic yard only, test
keys, no sends, no money, no live chain. This document summarizes
the passes for readers of the public repo; the regression tests in
`test/reverse-audit-pass{1,2,3}.test.ts` are the executable record.

No Neuron affiliation or integration is claimed anywhere in this
repo. "Neuron" in the package name is a research frame only.

## Counts

| Pass | Focus | New probes | Suite after | Breaks fixed |
|---|---|---|---|---|
| 1 | Security + Tier 3 / Article Zero fence | 29 | 187/187 ×3 | 8 (+2 hardening) |
| 2 | Evidence, store, deployment, claims | 24 | 211/211 ×3 | 12 (+5 hardening/labelling/claims) |
| 3 | Final verify, fresh variants, differential fuzz | 20 | 231/231 ×3 | 4 |

Total: **24 breaks found and fixed** across the three passes, on top
of the round 1–3 build regressions. Break counts and pass rates are
not security evidence; they are a record of what was attacked.

## Pass 1 — security + Article Zero (8 breaks)

1. Tier 3 downgrade via a tool registered narrower than its rule
   (classification now unions registry + rule effects).
2. Malformed presented material silently dropped, auto-allowing a
   read (now refused, never ignored).
3. Delegated child surviving successor narrowing (children are now
   bound by the current root envelope).
4. Pending execution token surviving capability revocation (tokens
   bind capability ids).
5. Delegation epoch spoofing (epoch must equal the parent's).
6. Expired successor envelope un-revoking the agent (refused at
   install and inheritance).
7. Simulation crash on malformed items and lost divergence labels.
8. Forged pruning-checkpoint total debit verifying against a
   genuine anchor pin (pins now bind total debit).

Also: the boolean ask-first grant was bounded only emergently; an
optional signed `askFirstAutoMaxAmount` cap was added.

## Pass 2 — evidence, store, deployment, claims (12 breaks)

1. Pending human token surviving approver revocation (tokens bind
   the approver).
2. Pending tokens surviving gate pause / gate capability revocation.
3. Delegation resetting the amount-spike baseline (children inherit
   the parent baseline).
4. Successor velocity narrowing defeated by pruned window history
   (7-day retention horizon; signed windows compile-capped there).
5. Resume trusting the unsigned delegation entry (authority now
   derives from the persisted signed delegation doc).
6. Checkpoint budget-available forgery with an empty retained log
   (pins bind budget-available).
7. Old pins (without total-debit/budget binding) could prune.
8. Verifier accepting checker-signed receipts that contradict the
   receipt grammar (kind/tier/verdict/auto/epoch consistency).
9. `call()` losing the token when the execute burn-commit threw
   (result + token returned for exactly-once recovery).
10. Async executor claiming success (thenable = outcome UNKNOWN).
11. Bare-constructor policy rotation bypassing the widening diff
    (root policy doc persisted; rotation diffed in code).
12. Token replay across store partitions (tokens bind the ledger
    partition).

Claims audit: the "zero human per action" claim now carries its
exact exception list in the README, demo, package description, and
code header; stale test counts were cut; "independently recomputes"
became "recomputes offline" (shared decision core).

## Pass 3 — final verify (4 breaks)

Fresh-variant re-verification of every pass 1+2 fix (different
actions, shapes, and paths than the original probes), plus the
pass-2 attack surface:

1. **Child clock-skew / token-TTL narrowing.** A live delegated
   child kept its delegation-time clock-skew bound and token TTL
   after a root successor narrowed them, so it could advance
   logical time and mint longer-lived tokens past the narrowed
   root bound. Both are now root-bound for live children, pending
   tokens included; simulation clock-poison projection was fixed
   with it.
2. **Checkpoint field grammar.** Forged checkpoint shapes
   (refill remainder ≥ 1000 or negative/fractional, checkpoint time
   after the first retained receipt or in the future, negative/
   fractional budget) verified. The verifier and anchor check now
   enforce checkpoint and receipt refill-field grammar.
3. **Twin-partition token replay.** Two distinct stores sharing one
   partition key produced the same token binding, so a token
   executed on the twin partition. Tokens now bind a persisted
   random ledger identity; restart on the same store keeps the
   binding, twin partitions refuse.
4. **Simulation gate-admin divergence.** Simulation projected
   allows while the gate was paused or the approver/capability was
   revoked, and escalate projections claimed exactness
   (`divergence: null`). Gate pause/revocation is now projected
   from a runtime snapshot at simulation start, and every gate
   projection carries its divergence label.

Pass 3 also measured, rather than assumed:

- **Store-sharing matrix.** Shared gate store + separate engine
  stores = double budget (total debit can exceed one capacity;
  host singleton duty), approver revocation propagates. Separate
  gate stores + shared engine store = one budget, combined caps
  hold, gate-admin revocation does not propagate.
- **Retention growth.** 300 auto reads over 300 s → serialized
  ledger 368,384 bytes (~1,228 bytes/action all-in), ~25 ms/action
  at that size; per-action store cost is O(ledger), so load cost
  grows quadratically until receipts are pruned below an anchor.
- **Live vs resumed child parity**: verdict/debit/share/ceiling
  identical in a differential test.
- **Evaluate-commit-throw recovery**: no token, no execution,
  budget intact after restart, fresh call succeeds exactly once.
- **Mixed legacy/new receipts**: legacy receipts without the `auto`
  flag verify with an explicit warning; legacy Tier 3 debit and
  fake-human debit receipts refuse.
- **Differential fuzz**: 40 seeded sequences × 60 ops = 2,400 ops
  mixing auto/human/delegate/revoke/halt-reset/restart/install;
  invariants asserted after every op (total auto debit ≤ capacity
  + decay, Tier 3 never auto, revoked never executes, token replay
  never executes). 348 auto allows, 155 human allows, 201 replays
  refused.

## Observes (documented residuals, asserted as-is in tests)

- Double budget across engine store partitions remains a host
  singleton duty; only token replay across partitions is closed.
- Gate-admin state is per-gate-store; revocation propagation needs
  a shared gate store.
- A pending named-human token survives envelope revocation/halt by
  design (human approval is independent of the auto envelope);
  approver revocation and gate pause kill it. Pause followed by a
  signed unpause before execution lets the token execute — pause is
  a stop while paused, not a permanent kill.
- Resume after a root envelope install is strict (fail closed;
  re-delegate). Availability cost, stated.
- Executor outcome UNKNOWN after throw/thenable needs out-of-band
  reconciliation; no executor receipt binds back to the snapshot.
- Checkpoint budget/time forged inside valid ranges with retained
  receipts is labelled store-trusted by the verifier; retained
  signed receipts and pin totals are what verify.
- Legacy artefacts (pre-pass tokens, delegation entries, anchor
  pins) fail closed; migration is re-issue / re-delegate / fresh
  anchor.
- Spike ramp under the factor bound, recipient aliasing, and
  baseline effects remain bounded only by budget debit, per-action
  cap, policy caps, and exact-string churn counting; the host must
  canonicalize recipient identity.
- Retention: burns/known-recipients/revocations are ledger-lifetime;
  window/spend history is kept to a 7-day horizon. Anchor/prune
  cadence is a load-bearing host duty (numbers above).

## Limits and verdict

Complete mediation, registry honesty, key custody, pin
distribution, approver comprehension, host clock/store behaviour,
and policy correctness are assumed, not proven. The gate and
verifier share a decision core (consistency check, not independent
verification). Three reverse-audit passes are evidence of attacks
survived, not a proof, and a further audit must re-attack these
fixes before any stronger wording.

**Ship as a fenced synthetic yard demo / public research repo**
with the README claim fences. **No-ship for production, live
funds, or protecting real people** without host/process isolation,
a real transactional store, key-custody and pin-distribution
design, approver UI work, executor receipt binding, incident
runbooks, and a fresh audit of that deployment shape.

## Gemini audit follow-up (v0.7.1)

External Gemini reverse audit of its own v1 kit applied and verified
against this repo by a dedicated reverse-audit node (3 passes).
Replay binding, alg pinning, canonical, TOCTOU: held, probe-verified.
Fixed: CI workflow prepared (read-only permissions, SHA-pinned
actions, offline socket block; push pending workflow-scope token), canonical NFC/LF/surrogate/integer rules,
strict duplicate-key JSON intake, narrowed public exports, engines
floor 22.18. Residuals documented in THREAT_MODEL.md: plugin
confused-deputy fence, single-host key custody, complete mediation
assumed. 240/240 tests x3 offline.

## Gemini deepFreeze follow-up (v0.7.2)

Proven gap: deepFreeze used Object.keys, so symbol-keyed and non-enumerable children stayed mutable; already-frozen parents shielded mutable children. Fix: Reflect.ownKeys traversal with data-descriptor reads, cycle-safe seen set, accessor refusal without getter invocation. Plain-data fence: non-plain/internal-slot/function values refused atomically after preflight; proxy inputs are out of scope (traps undetectable in JS), built-in callers pass non-proxy plain data. Regression pinned in test/gemini-audit.test.ts. 241/241 tests x3 offline at v0.7.2.

## Gemini phone-audit follow-up + reverse audit of the fixes (v0.7.3)

Phone audit fixes: strict-JSON unsafe-integer/-0/DEL/__proto__ refusal
with sticky-regex scanning, FileAuthorityStore lock/CAS parity,
strict/half-signed envelope and legacy-shape refusal in both stores,
fsync durability, fail-closed helper getters, wider offline guard,
CI byte-equality pin.

A dedicated reverse-audit node then attacked those fixes in three
passes and found, before any push: (1) the phone build's deepFreeze
had regressed the v0.7.2 public fix (Object.keys only: symbol and
non-enumerable children stayed mutable, accessors silently skipped,
Map/Date/function accepted, deep graphs stack-overflowed) — public
implementation and regression restored; (2) offline-guard bypasses:
spawn shell:true ran arbitrary shell, fake/comment NODE_OPTIONS
containing the guard substring left children unguarded, --import-loaded
children inherited no guard, dns.Resolver queried unblocked — guard
now forces itself into re-spawned node children, refuses shell and
--inspect, blocks Resolver prototypes, server listen, and workers;
(3) an existing-but-empty state file silently reset unsigned stores,
strictKeys missed symbol/hidden fields, and strict-JSON intake had no
node bound — all refused/bounded now. The phone tree also was not a
superset of the public tree (public README, README-yard.md, .gitignore,
Gemini audit sections, and the deepFreeze regression were missing);
restored, so this tree is a strict superset of v0.7.2 plus the phone
fixes. 260/260 tests x3 offline, demo exit 0.

## Gemini fixes-pack audit + reverse audit of the class (v0.7.4)

Gemini verified the v0.7.3 fixes pack (42 files) and proved one minor
break: deepFreeze accepted Array subclasses (prototype check skipped
for arrays). Fix applied as suggested, regression pinned.

A dedicated reverse-audit node then ran three passes on the fix and
its sibling fences and proved the same class was worse elsewhere:
(1) snapshotFreeze gated on Array.isArray with no prototype check and
called v.map on the unvalidated array — a subclass with lying
map/includes survived snapshotting, so a signed read-only envelope /
capability compiled with includes() answering true for pay/send tools
(authority widening, end-to-end); snapshot output could be a subclass,
a non-array, or retained mutable refs. (2) canonicalJson same shape:
verifyDoc verified a signature over approved actions for a doc whose
actual actions differed; accessor indices ran getters during hashing;
[,] collided with []; sparse million-length arrays counted as one
node. (3) strictKeys accepted class instances, accessor fields, and
inherited authority; raw .map/.every entry points (verifyApprovalLog
log/disclosed/spendEvents, buildBatch, chainHashOf, evidenceHashOf)
mapped unvalidated top-level arrays; compilePolicy surfaced the new
deepFreeze refusal as a raw Error instead of PolicyError.

Fixes: one shared plainArrayValues fence in canonical.ts (exact
Array.prototype; own keys exactly length + indices 0..length-1; every
index present, enumerable, data descriptor; sparse length counted
against node budget before iterating; values read by index loop, no
method ever called on the unvalidated array) used by canonicalJson,
snapshotFreeze, and the raw-map entry points; deepFreeze array
prototype check; canonicalJson refuses symbol/hidden object fields;
strictKeys refuses non-plain prototypes and accessor fields;
compilePolicy wraps deepFreeze refusal in PolicyError. Regressions
pinned in test/gemini-audit.test.ts. Observes kept honest: deep-frozen
is not canonical plain data (extra props/holes freeze in deepFreeze,
refused at canonical/snapshot); cross-realm arrays refused fail-closed
(no in-repo caller); proxy traps remain out of scope as documented.
263/263 tests x3 offline (262 pass + 1 CI-workflow skip in a tree
without .github/workflows/ci.yml), demo exit 0.

## Gemini v0.7.4 verification + adjacent-throw reverse audit (v0.7.5)

Gemini verified the v0.7.4 fixes pack: zero proven breaks, both fixes
closed, one observed minor gap: plainArrayValues unguarded on
pins.disclosedPayloads in verifyApprovalLog (src/verify.ts) — a
non-plain/sparse disclosedPayloads threw to the outer fail-closed catch
(ok=false but headHash genesis, counts reset, pinChecked false) instead
of a specific verdict problem. Fixed exactly as Gemini suggested
(try/catch -> "disclosedPayloads malformed"), regression pinned
(subclass + sparse, pinChecked/head preserved).

A dedicated reverse-audit node then ran three passes on the adjacent
throw class (104 + 56 + minimal-repro probes, runnable, offline).
Composed paths held (gate.evaluate, plugin, autonomous
evaluate/execute/revoke/delegate, verifyCapabilityChain,
verifyAnchorPin). Proven escapes lived in leaf verdict helpers without
their callers' outer catch. Major, all fixed fail-closed with
regressions in test/gemini-audit.test.ts: strictKeys itself threw on
proxy/revoked-proxy traps, inherited by checkEvidence (plus evil-toString
kind, opts getter), signedEnvelopeProblem, policyStateShapeProblem
(plus every-lie false shape-ok); validateNeuronReceipt read fields
before strictKeys (getter/proxy throws); capabilityCovers returned true
on subclass/string includes-lies and malformed maxAmount, isNarrowing
subset-lie returned null; checkReceiptProof threw instead of false;
verifyAutonomousReceipts had no outer catch (float receipt, null opts,
anchorPin getter escaped); classifyAutoTier threw on null/getter
proposal, siblings debitMilliFor/diffPolicy/diffAutonomousEnvelope/
windowSum threw on malformed input; installEnvelope(null) TypeError
escaped {ok,reason}; simulate accepted subclass items and projected
allow. Minor verdict-quality, also fixed: verifyBundle generic-only
problems on float fields; verifyApprovalLog per-receipt generic +
stateHash cascade, pruned-list and effectiveEffects guards,
disclosedPayloads proxy-length trap; gate finish certificateHash
unguarded (unhashable cert -> internal_halt, no committed receipt,
refusal-counter bypass) now genesis-guarded like payload/presentation
hashes; compilePolicy raw Error instead of PolicyError on signed float
approval/evidence ages and throwing trustedIssuers.get;
plainArrayValues length budget checked before the descriptor loop
(huge dense arrays refused O(1), snapshot/canonical/evidence/chain
callers capped). Observes kept: construction/hash helpers throw by
design, verdict callers pre-validate or catch; consistently-lying
proxies undetectable in JS as documented. Yard prototype, no live
claim. Test counts in the v0.7.5 commit message / pack notes.

## Gemini v0.7.5 verification + efficiency/maxLen reverse audit (v0.7.6)

Gemini verified the v0.7.5 fixes pack: zero proven breaks, disclosedPayloads
gap closed, 11 adjacent paths hardened, zero regressions. Two observed
minors: isStringList called twice per receipt on pruned lists, and
plainArrayValues callers without maxLen. Fixed: stringListValues computed
once (also evidenceHashes), every plainArrayValues caller passes a budget
(PLAIN_ARRAY_INTAKE_MAX 10k presented/intake, PLAIN_ARRAY_LOG_MAX 1M
log/state; chainHashOf and runtimeRevokedApprovers use log bound so a
deep policy chain or long revocation list is not falsely refused),
regression pinned with oversized sparse arrays.

Dedicated reverse-audit node, 3 passes. Proven and fixed: buildBatch
Math.min/max/sha256 spreads RangeError at ~200k receipts (loops +
incremental hash now); pruned-spend indexOf+splice front-prune quadratic
(one count-map filter rebuild); capability subset every/includes quadratic
at 10k lists (parent Set). Proven scale ceilings kept as observes, not
cured by bounds: receipt snapshot intake budget (~10k nodes/262k chars)
rejects receipts signalling >~4.1k pruned hashes and stateSnapshot lists
of that size; initialState/checkpoint/bundle snapshot ceiling ~5k retained
calls; verifyAutonomousReceipts whole-array snapshot rejects logs of a
few hundred receipts; canonical stateHash node counting caps tracked
state ~500k entries and state-file parse budget bricks retained receipts
~16-20k without pruning; per-receipt stateHash recompute plus never-pruned
calls is lifetime O(N^2 log N); raw state-file read has no byte cap before
parse; aggregate multi-field budgets missing. 1M is an O(1) refusal bound
for hostile arrays, never a supported-size claim. Yard prototype, no
live claim. Test counts in the v0.7.6 commit message.

## Gemini v0.7.6 verification + minor-notes reverse audit (v0.7.7)

Gemini verified the v0.7.6 fixes pack: zero proven breaks, both v0.7.5
minors closed, quadratics fixed, maxLen on all 17 plainArrayValues
callers, zero regressions. Two observed minors: duplicate untracked
prunedSpendCommitments logged once per unique key (verdict unchanged),
and buildBatch NaN startedAt leaving firstMs at Infinity on unvalidated
receipts. Fixed: problem logged per occurrence (tracked duplicates
still remove exact count), buildBatch validates safe-integer
startedAt/completedAt before hashing. Regression pinned.
Dedicated reverse-audit node, 3 passes on adjacent duplicate-logging
and NaN/Infinity/float numeric-input paths. Proven medium fixed:
verifyAnchorPin/verifyAutonomousReceipts NaN caller opts silently
disabled stale/lag/rollback/budget checks — opts now safe-integer
validated fail-closed. Proven minors fixed: nextChain field-width
pinning (leafCount coercion, byte-shift prev/dataHash collision),
proveReceipt/checkReceiptProof batchIndex validation, buildBatch
inverted/negative/-0/null/getter receipts, makeHeadPin plain-array
fence on empty, counts __proto__/constructor corruption (null-proto
map), direct-helper NaN fail-opens (verifyCapabilityChain,
checkEvidence, windowSum/windowCount count-all on malformed window,
deriveTier ceiling grammar, isNarrowing numeric grammar,
debitMilliFor NaN/negative base), buildCertificate tier/expiry,
approvalRenderingFor malformed expiry renders do-not-sign,
verifyMerkleProof null root/proof returns false. Observes kept:
prunedBurnHashes duplicates never log (admin-prune asymmetry),
first-only collapsed diagnostics, autonomous verify first-defect
break with full count/head. 268 tests, 267 pass + 1 CI-workflow skip
x3 offline, demo exit 0. Yard prototype, no live claim.
