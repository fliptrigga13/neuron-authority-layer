# Reverse audit summary — 2026-12-26

Three swarm build rounds, each attacked by an independent adversarial
verifier, then a dedicated reverse audit node ran three passes over
all swarm intel: security and Article Zero routing, evidence/store/log,
and claims/market. Findings fed fixes; this package is the final fix
build after those passes. Synthetic cases only.

## What the audit broke, and what changed

- Amount omission and economics decoy args could bypass caps and
  ask-first bounds. Fixed: absent amount covers no non-read effect;
  divergent or unbound economics args halt.
- Store delete/rollback and silent successor inheritance could reset
  replay state. Fixed: monotonic signed store counter, fail-closed
  delete/rollback in process, successor construction must prove
  inheritance or issuer-signed reset.
- Log verifier accepted checker-signed invalid allows. Fixed: registry
  effect, read amount, policy window, decoy args, revoked nonce, and
  token/certificate binding rechecks in disclosed mode.
- Receipts embedded plaintext. Fixed: hash-only receipts by default;
  plaintext only in explicitly opted-in audit bundles with a warning.
- Hostile inputs could throw through the gate. Fixed: one safe
  error-text path, descriptor-safe canonical JSON, bounded intake,
  plugin/store/clock faults halt or return not-ok.
- Pass 3 N1/N2: issuer-only clock checkpoint at poisoned time could floor logical time; WYSIWYS rendering truncation could cut payload hash. Fixed: dual issuer+approver co-signature with explicit floor and warning ack, never automated from host clock; rendering hard-capped with payload hash line before truncatable args.
- Claims outran evidence. Fixed: name fences, assumptions inventory,
  allowed/not-allowed claim wording in README-yard.md.

## Proof after fixes

94 builder tests pass in three identical runs; synthetic demo exits 0;
hash-only log verifies against pins; truncation and no-pin fail.
Three identical runs prove determinism on synthetic cases, not
battle proof.

## Remaining observes / unknown

No independent second implementation; shared decision core is
common-mode. No Neuron integration, SDK, testnet, or terms observed.
Registry honesty, key custody, pin distribution, approver UI/quorum,
and complete mediation are assumed. Market, buyer, and revenue are
hypotheses with no payer evidence yet.
