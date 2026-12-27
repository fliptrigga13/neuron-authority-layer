# Gateway + Approver Flow (yard prototype)

Agent submits to the gateway. Auto-allow inside the signed envelope
executes inside `AutonomousGateway`; the execution token never leaves
the process. Queueable Tier 2/3 escalations enter a pending queue.
A named approver fetches the exact WYSIWYS rendering with signed
fetch-auth, signs the gateway-assigned challenge (nonce `gw:<pendingId>`,
expiry = pending expiry) locally, and the gateway finalizes
synchronously through the full gate again: pause, revocations, caps,
capability, evidence freshness, token binding and rendering are all
re-checked at finalize time. The certificate is minted fresh at
finalize with the current allowance hash.

Signed deny tombstones the exact payload hash: identical resubmission
is refused (no approval shopping for that exact payload; a new callId
is a different payload hash and queues again, stated plainly).
Signed-approver mismatch attempts are receipted and counted; 5 expire
the pending. Unauthenticated garbage never expires a pending and its
attempt receipts coalesce after the cap.
Every transition leaves a checker-signed, hash-bound approver receipt (ids hashed, no plaintext payload)
cross-linking gate/auto receipt hashes. Rendering text, recipient,
amount and args never enter receipts.

Surfaces:

- `src/approver-gateway.ts` — transport-agnostic core:
  `submit / listPending / showPending / approve / deny / status / receipts`.
- `src/approver-http.ts` — localhost HTTP adapter, binds 127.0.0.1
  only, strict JSON, 256KB body cap. Routes: `POST /v1/submit`,
  `GET /v1/pending`, `GET /v1/pending/:id`,
  `POST /v1/pending/:id/approve`, `POST /v1/pending/:id/deny`,
  `GET /v1/status/:id`. Fetch-auth rides `x-approver-auth`
  (base64url signed decision doc, single-use nonce).
- `src/approver-cli.ts` — approver signs locally; key never sent.
  Prints rendering verbatim, requires typing the last 6 chars of the
  payload hash. No `--yes`.
- `scripts/approver-demo.ts` — synthetic end-to-end demo.

Fences, plain: in-memory pending store (restart expires pendings,
fail closed; old tokens match no new pending; deny tombstones,
duplicate fence and approver receipt chain are also in-memory and
lost on restart, so a denied exact payload can resubmit after
restart), status by pendingId is a capability (128-bit random id;
anyone holding it on localhost can read state and executed output),
terminal pendings and receipts are retained for process life
(unbounded growth is a yard fence, prune/pin is later work), a
captured approval token presented directly to the gate with a
self-minted certificate bypasses queue state for that exact payload
once (gate burns nonce/call on allow), single named approver
(no quorum), localhost only, no TLS, no push notification, no
file-backed pending store, no Neuron integration, no mainnet, no
money, no production or person-protection claim. Mediation is tested
only for this gateway path; if the agent can reach the real tool by
another route, complete mediation is still a host duty. Signature
binds the rendering; it cannot prove a human read it, was uncoerced,
or held the key personally. Pending expiry is capped by evidence
freshness, capability/proof/policy expiry and approval max age;
Tier 3 pendings are short by the existing evidence law.
