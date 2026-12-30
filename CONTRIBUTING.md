# Contributing

Synthetic yard prototype. No Neuron affiliation or integration, no
mainnet, no money movement, no production or person-protection claim.

## Magnet only

This project does not chase testers or contributors. No cold outreach,
no direct-message pitches, no tagging people to recruit them. If you
found this repo on your own and ran the tester pack, a report through
the issue template is welcome. Nobody will chase you for a reply.

## Synthetic data only

Every example, test, issue, and pull request uses synthetic data only.
Never post real names, personal data, private messages, wallet
addresses, keys, seed phrases, tokens, home paths, or usernames.
Redact secrets and private local paths before posting any output.

## Tester reports

Run `node scripts/tester-pack.ts` from the repo root and paste only
the summary block through the External tester report issue template.
Report your first run before changing setup to chase a pass. A FAIL or
blocked run reported plain helps as much as a pass. Never round a SKIP
up to a PASS.

A proven break goes private first through `SECURITY.md`. Do not post
exploit detail in a public issue.

## Pull requests

Keep changes small and claim boundaries intact. Tier 2 disclosure and
the yard-only fence stay in place. Tests must pass offline with zero
dependencies added. Do not add network
calls, telemetry, or real-data fixtures.
