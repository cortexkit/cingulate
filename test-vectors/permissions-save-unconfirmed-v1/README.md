# Removing a rule while permitted work finishes (0.66.0)

These samples run the Approvals (Cingulate) handlers with a scripted daemon
and a stand-in for Browser and Computer Use (`cerebellum`). The holder
declares `permissions/v1` and `grant-revoke/v1`. Each case starts with a
fresh store and uses a seeded source for revoke IDs.

The contract is in [permissions/v1](../../docs/contracts/permissions-v1.md)
and [grant-revoke/v1](../../docs/contracts/grant-revoke-v1.md).

The `phone`, `paired-desktop` and `local-desktop` cases cover both the single
`permissions.revoke` form and `targets` with `scope: "this_computer"`. The
replies say `pending` and carry the holder's message. A target result also
identifies the row by `module`, `id` and `row_key`.

The local-desktop sequence lists the row before removal, queues the revoke,
and lists the row with `revoke_pending: {requested_at_ms}`. Repeating the
revoke while the work is unfinished still answers `pending` with the message.
Then the holder stops listing the row and publishes a `grant_revoke_applied`
confirmation with outcome `revoked`. The next list has no row, and another
revoke answers `already_gone`.

The invalid-message case shows that a multi-line message is omitted and the
reply is still `pending`.

Regenerate `cases.json` and `SHA256SUMS` from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_save_unconfirmed_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
