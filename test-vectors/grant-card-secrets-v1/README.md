# Served grant cards: automations and secrets

- `README.md`: this index.
- `cases.json`: handler-derived exchanges for `flow-api-key`, `flow-site-login`,
  `agent-secret`, `agent-secret-head-only`, `agent-secret-with-workers`,
  `local-program`, `local-program-destination-only` and `version-upgrade`, each on
  `paired-phone`, `paired-desktop` and `local-desktop`.
- `SHA256SUMS`: SHA-256 pins for the two files above.

Each case names `case`, `approver`, `requester` and
`signer_public_key_sec1_b64url`. `file`, `get`, `list`, `approve`, and
`requester_get` capture `method`, `params`, and `reply`. Handler successes are
framed as `{"result":…}`; refusals are in `reply.error`. Watch `items` are
unframed events (`type`, and where applicable `cursor` and `card`), not
`{"result":…}` replies. The `watch.params` and `old_reader.watch.params` carry
the corresponding `clientFeatures`.

The current reader declares `grant-card` and `grant-card-secrets`. Each old
reader declares `grant-card` and `grant-card-groups` but lacks `grant-card-secrets`:
its `list` is empty, `get` refuses with `elicitation_not_found`, `answer` refuses
with `elicitation_grant_card_required`, and its `watch` next shows only the ordinary
grant from `later_v1_filing`. Its attempted answer did not settle the card.

The `grant.card` render includes `holder.flow` on flow rows, `subject.destination`
and `subject.destination_line` on secret rows, and row-level `methods` only on
the API-key flow row. `replaces` names the previous grant on the upgrade card.
The approved card returns `grant_container_b64url` only in `requester_get`.
`decline` captures the separately filed card (`file`, `answer`, `requester_get`)
with no signed container. On each vault filing, the `issuer` in decoded
`record_b64url` and `payload_b64url` is `claustrum`.

## Changes since the `grant-card-secrets-v1` tag

- `cases.json` records `subject.destination_computer` (`name`, `name_source`)
  in served local-program rows. The new `local-program-destination-only` case
  shows a device name from Connected Devices for a destination machine that is
  not in `computers` and has no flow holder. The existing `local-program` case
  shows the unknown-computer fallback.
- `SHA256SUMS` records the new vector and README digests.

## Changes since the `grant-card-secrets-v1.1` tag

- Agent-held secret cards render `holder.workers`, also present in the signed
  payload. The `agent-secret-head-only` card shows `false` and has an expiry;
  `agent-secret-with-workers` shows `true` and has no expiry.
- `SHA256SUMS` records the new card and README digests.

Regenerate with `cargo run -p cingulate-vectors --example generate_grant_card_secrets_vectors --locked`.
Pass `-- --check` to compare with the committed bytes without writing files.
