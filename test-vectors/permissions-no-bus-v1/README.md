# Permissions removals without the message bus, v1 (next release)

These samples use the real Approvals (Cingulate) handler with a fake daemon and
a fake Service Connections holder (`plexus`). The holder declares
`permissions/v1` and `grant-revoke/v1` except in the explicitly non-durable
case. Every case starts with a fresh scratch store and a seeded source for new
revoke ID suffixes. All names and ids are invented.

The contract is in
[grant-revoke/v1](../../docs/contracts/grant-revoke-v1.md#a-computer-without-the-message-bus-next-release).
A complete catalog with no `ckbus` entry proves that this computer has no
message bus. An incomplete catalog does not prove that, and an older daemon's
missing `catalog_complete` member keeps the established durable behavior.

## Recording

Each case records:

- `catalog`: the module ids and readiness in the `catalog.list` reply, plus
  `catalog_complete` when that reply carries the member;
- `route` and `request`: the operator route and either the single-row or
  `targets` form of `permissions.revoke`;
- `operator_confirm` and `daemon_answer`: the exact confirmation request and
  scripted answer, or `null` when no confirmation was requested;
- `provider_calls` and `published`: every holder call and every durable revoke
  event;
- `outbox_revokes`: the number of rows in the revoke outbox after the request;
- `reply`, or `error` for a whole-request refusal.

## Cases

| Case | What it shows |
| --- | --- |
| `not-ready-single`, `not-ready-targets` | With a complete catalog and no bus, a holder that is not running answers `module_unreachable` before a confirmation or provider call. |
| `ready-single`, `ready-targets` | A running holder gets the direct revoke in both request forms. Nothing is queued or published. |
| `lost-reply-single`, `lost-reply-targets` | Without an outbox, a lost direct reply answers `module_unreachable`, not `pending`. |
| `save-unconfirmed-single`, `save-unconfirmed-targets` | The direct `save_unconfirmed` exception still answers `pending` with the holder's valid message, without creating an outbox row. |
| `invalid-save-unconfirmed` | Without durable delivery, an invalid `save_unconfirmed` message cannot turn the reply into `pending`. |
| `all-computers` | An all-computers removal cannot use the absent bus and answers `scope_unsupported` before confirmation. |
| `deny-single`, `deny-targets` | Removing a "Don't allow" rule still requires the `permissions.unblock` device check before the direct revoke. |
| `bus-listed-not-ready` | A listed `ckbus` counts as installed in any state. The established durable path stores and publishes the removal and answers `pending`. |
| `incomplete-single`, `incomplete-targets` | `catalog_complete: false` with no listed bus refuses a durable removal with retryable `permissions_unavailable` before any side effect. The targets case also contains a non-durable holder, showing that one durable target refuses the whole batch. |
| `incomplete-non-durable` | The same incomplete catalog does not block a holder that has no durable declaration. |
| `complete-missing` | An older daemon omits `catalog_complete`; a missing bus row therefore keeps the established outbox, publication and `pending` behavior. |

Regenerate `cases.json` and `SHA256SUMS` from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_no_bus_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
