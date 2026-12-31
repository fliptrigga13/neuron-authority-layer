# Threat model and trust boundaries

Yard prototype. This file states what is trusted, what is not, and where
the fence ends. Nothing here is a production or person-protection claim.

## Caller identity (not hand-waved, not solved beyond the yard)

- A proposal's `agentId` alone proves nothing. Identity is the
  presenter proof: an Ed25519 signature by the policy-registered agent
  key over the exact action hash, policy hash, a single-use nonce, and
  an issued/expiry window (`presenterProofFor`, domain
  `neuron-authority/presenter-proof/v3`). Replay burns the nonce. In
  session-key mode the gate mints the proof from a gate-held session
  key; it then shows gate session, not agent possession.
- Capability chains are holder-bound the same way; delegation only
  narrows. A stolen capability without the holder key cannot present (outside session-key mode; in session mode the gate mints the proof for the session agent).
- What this does NOT prove: that the key holder is a particular human
  or process. Key-to-identity binding is an enrollment duty of the
  host, undischarged in this yard build.

## Key custody (single-host limit, stated plain)

- Test keys only. Private keys are raw hex in process memory
  (`cloneKeyPair` snapshot-copies them so caller mutation cannot swap
  keys mid-flight, but memory disclosure still discloses them).
- Same-UID attacker = game over for signing keys on that host. Real
  use needs hardware-backed custody (HSM/KMS/secure enclave), separate
  UID/process for the checker, and a pinned checker public key
  distributed out-of-band. None of that exists here.
- Revocation exists for envelopes, agents, capabilities, approvers,
  and gate admins; un-revoke needs a higher epoch. Revocation cannot
  un-sign receipts already issued.

## TOCTOU (check vs execute)

- Intake is snapshot-frozen: accessors, circular refs, class instances
  (including Array subclasses with lying map/includes/species, extra or
  hidden array fields, and holes), and hostile getters are refused at
  the boundary by one plain-array/plain-object fence, then the clone is
  deep-frozen. The gate evaluates the frozen snapshot, never the
  caller's live object.
- Policy swap between check and execute: the decision binds the policy
  hash; policy rotation requires successor inheritance or a signed
  reset, and widening requires an issuer-signed ack bound to old+new
  policy hashes. A bare-constructor rotation bypass is closed in code.
- Execution binding: the executor receives a single-use token bound to
  the exact snapshot, ledger state, approver, and capabilities;
  replay/forgery/mismatch refuse. The executor must execute the frozen
  snapshot, never re-read mutable args.
- Residual: complete mediation is in-process only in this yard build.
  If the agent can call the tool without the gateway, no check here
  matters. Real deployment needs process isolation so the gateway is
  the only path to the tool. Host must also share ONE gate store and
  ONE engine store; separate partitions double the budget (proven,
  documented in README).

## Receipts and replay

- Approval receipts are hash-only and Ed25519-signed by the checker key
  (domain `neuron-authority/approval-receipt/v3`), with synthetic
  unsigned exceptions: non-allow receipts rate-limited per logical hour,
  checker-invalid verdicts synthetic unsigned with nothing committed,
  and internal-halt verdicts synthetic unsigned when the store does not
  recover. Verifiers pin the checker public key out-of-band. Unsigned
  marks are rejected by default (`unsigned-test`) or always
  (`unsigned-halt`).
- Replay binding: receipt binds payloadHash, argsHash, policyHash,
  presentationHash (capability chain + approval token + certificate +
  evidence + presenter proof, nulls for absent), approval/cert/
  presenter nonce burn commitments, callHash, prevReceiptHash, and
  started/completed timestamps. Approval tokens and presenter proofs
  carry nonce + issuedAt + expiresAt windows; presenter, certificate, and call nonces burn on allow; approval nonce burns at Tier 2/3 in the gate and at any tier through autonomous mode.
- Canonical form: sorted keys, NFC-only strings and keys, LF only
  (CR refused), no lone surrogates, integers only (amounts are decimal
  strings). JSON text intake (`parseStrictJson`) refuses duplicate
  keys, including escape-equivalent duplicates.
- A hash alone is integrity, not authentication; every trust-bearing
  record here is signed or chained to a signed head pin. Tail
  truncation is invisible without an anchored pin held elsewhere.

## Non-goals

No Neuron integration or affiliation, no live chain, no money movement,
no formal proof, no production identity, no person-protection claim.
Tier 3 irreversible-on-person actions always need a named human bound
approval; there is no autonomous path at any budget.
