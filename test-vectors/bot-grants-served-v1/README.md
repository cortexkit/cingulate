# Served bot-grant switch vectors, v1

Served by `ck-cingulate` 0.48.0 and later (no code change was needed). These files record what Cingulate actually serves
for the Credential Vault bot-grant switch, not the vault's filings. The card
cases reuse the served shape of [`grant-card-v2.3`](../grant-card-v2.3/): each
case records `file`, operator `get`, `list` and `watch`, the signed `approve`
answer, the requester `requester_get` with its `grant_container_b64url`, and
the old-reader `old_reader` and `old_watch` that prove an older reader still
misses the v2 card and then sees a later v1 card. The permissions samples reuse
the operator route of [`permissions-fleet-v1`](../permissions-fleet-v1/).

Source: claustrum tag `bot-grants-switch-v1.1` (commit
`860c5fe3aece9192a618c10e0cb7fa0e8b5cb9e0`), under
`crates/credentials-module/tests/fixtures/bot-grants-switch-v1/`. The
producer's full `SHA256SUMS` has SHA-256
`87762ffbe88c23bba54f4d0f1d5a07639fe46d614505f537ad93c4ce3196fb5b`.
The local fixture `SHA256SUMS` in
`crates/ck-cingulate/tests/fixtures/claustrum-bot-grants-switch-v1/SHA256SUMS`
contains the producer entries for the six replayed files.

The two card cases in `cases.json` file the vault's grant filings as
`reserved:claustrum` through the real handler on a scratch store:

- `proposal`: the single-row `use` card
  (`proposal-consent-request.json`, grant
  `00000000000000000000000000000000`, one computer
  `0000000000000000000000000000000a`). Filed at `1794355300123` ms, before its
  signed delivery deadline `1794441700123` ms.
- `migration`: the 37-row `keep_existing` card
  (`migration-consent-request.json`, grant
  `a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2`, computers
  `10000000000000000000000000000000` and
  `20000000000000000000000000000000`). Filed at `1800000000000` ms, before its
  delivery deadline `1800000600000` ms.

Each card case records, in order:

- `file`: the `consent.request` filing request and reply.
- `get`, `list` and `watch`: the paired phone
  (`reserved:callosum`, `fed-phone:<device>`) `consent.get` and
  `consent.list_pending` replies and the `consent.watch_pending` item. `watch`
  holds `params` and `items` (`reread`, then `changed`).
- `paired_desktop_list`, `paired_desktop_get` and `paired_desktop_watch`: the
  paired desktop (`reserved:callosum`, `fed-app:<device>`)
  `consent.list_pending` and `consent.get` replies and the
  `consent.watch_pending` item, with the same `params` and `items` shape as
  `watch`.
- `local_desktop_get`: the local desktop (verified `operator_app:
  alfonso-desktop`) `consent.get` reply.
- `approve`: the signed `consent.answer` approve request and reply on the
  paired phone. The request carries `clientFeatures: ["grant-card",
  "grant-card-groups"]` and `grantSignature`; the operator reply carries no
  `grant_container_b64url`.
- `requester_get`: the requester (`reserved:claustrum`) `consent.get` after
  approval, carrying `answered_choice_id: approve` and the signed
  `grant_container_b64url` (the filed record and payload bytes plus the
  approval signature).
- `old_reader`: the old-reader refusal case on the paired phone with only
  `grant-card`: `list` and `groups_feature_only_list` show no records,
  `get` refuses `elicitation_not_found`, and `answer` refuses
  `elicitation_grant_card_required`.
- `old_watch`: the old watch with `params` (`clientFeatures: ["grant-card"]`)
  and `items` (`reread`, then the later v1 card `changed`), plus
  `later_v1_filing` (the `plexus` v1 notes filing that the old watch sees).

Every card shows `default: decline` and `onExpiry: deny`. Computer names are
unknown. Each sample includes the test signer's
uncompressed P-256 SEC1 public key in `signer_public_key_sec1_b64url`.

The four permissions samples serve each recorded vault inventory row through
the real `permissions.list_all` handler, which expands computer IDs with joined names
and apply status. They run on the operator route used in `permissions-fleet-v1` (`reserved:callosum`
on an operator surface). Each triple records `tag`, `method`
(`permissions.list_all`), `now_ms` (`1060000`), `request` (`{}`), `route`
(`principal`, `operator_surface`, `sim_surface`) and `reply`:

- `permissions-migrated`
- `permissions-partly-removed`
- `permissions-second-covering-grant`
- `permissions-v1-only`

Each `.json` is the pretty reply, each `.jcs` is the canonical compact bytes,
and each `.sha256` is the SHA-256 of the `.jcs` bytes.

The cards in `named-cards.json` come from claustrum tag `grant-subject-names-v1`
on the same commit. `named-cards.json` (since tag `bot-grants-served-v1.1`, served by 0.70.0 and
later) holds three more cards whose filing names its bots and saved keys in
`grant.subject_names`: `migration` (several bots), `proposal` (one new
repository) and `secrets-switch` (a batch of six records). Each case has `file`
and the paired phone's `get`; both Desktop routes get the same card. Apps
receive the names only in the rendered rows. An agent that the directory knows
has `name_source: "directory"`; `agent_example_c` isn't known, so its ID shows.

| Files | Route and purpose |
|---|---|
| `cases.json` | Both vault card cases with the frames above. |
| `named-cards.json` | The three cards with display names. |
| `issue-label-cards.json` | Three cards with the group "Set labels on other people's issues": all seven groups for one repository and for 42, which almost fills a signed record, and the new group alone for two bots. |
| `permissions-migrated.json`, `.jcs`, `.sha256` | `permissions.list_all` for the migrated vault row. |
| `permissions-partly-removed.json`, `.jcs`, `.sha256` | `permissions.list_all` for the partly-removed vault row. |
| `permissions-second-covering-grant.json`, `.jcs`, `.sha256` | `permissions.list_all` for the second covering-grant vault row. |
| `permissions-v1-only.json`, `.jcs`, `.sha256` | `permissions.list_all` for the v1-only vault row. |

```sh
cargo run -q -p cingulate-vectors --example generate_bot_grants_served_vectors --locked
```

Append `-- --check` to compare without writing. The same command checks every
file in this folder, including `SHA256SUMS`.
