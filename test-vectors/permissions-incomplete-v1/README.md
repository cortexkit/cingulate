# Incomplete permissions and revoke messages, v1 (0.71.0)

The real Approvals handler runs against a fake daemon, Browser and Computer Use
(`cerebellum`), Service Connections (`plexus`), and a scratch store. All names
and IDs are invented. See
[permissions/v1](../../docs/contracts/permissions-v1.md#incomplete-permissions-0710)
and [grant-revoke/v1](../../docs/contracts/grant-revoke-v1.md#cingulate).

List requests are recorded with their route, request body and reply. Revoke
requests also record the `operator.confirm` request and answer and the
provider calls. The `revoked` message sentence is:

> The saved approvals couldn't be read, so no Fonso on this computer can change Calendar, Contacts or Reminders now. You can turn it on again for each.

| File | What it shows |
| --- | --- |
| `incomplete-phone.json` | On a paired phone, `cerebellum` lists the two rows it could read with `incomplete: true` while `plexus` lists its complete rows. With `incomplete-permissions` the `cerebellum` entry carries `incomplete: true`; the same request without the feature omits `incomplete` and keeps the previous `version`. |
| `incomplete-local-desktop.json` | The same two-module listing and feature comparison on the local Desktop route. |
| `stopped-phone.json` | After an incomplete read of `cerebellum`, the module stops. With both `last-read-permissions` and `incomplete-permissions`, `last_read` carries `incomplete: true` beside `read_at_ms`; with `last-read-permissions` only it has the rows without `incomplete`; without features it has neither. |
| `recovered.json` | After reading only some permissions, `cerebellum` reads all three again with no `incomplete`. A request with `incomplete-permissions` omits `incomplete` and matches the version without the feature, and `last_read` after a later stop is complete too. |
| `since-version-upgrade.json` | An app holds a `version` from a request without `incomplete-permissions` made while `cerebellum` was incomplete. Sending it as `since_version` with `incomplete-permissions` returns the full list with `incomplete: true` and a new `version`, and a repeat with that new version answers `unchanged`. |
| `revoked-message.json` | A `permissions.revoke` in `{module, id}` form gets `{"outcome":"revoked","message":...}` from `cerebellum` and returns the sentence unchanged, with no client feature. |
| `revoked-targets-message.json` | The same `revoked` reply with `message` in `targets` form, returned with `message` in that target's result. |
| `revoked-long-message.json` | A `revoked` reply whose `message` is 201 characters: Approvals drops the message and returns plain `{"outcome":"revoked"}` for `{module, id}`. |
| `revoked-targets-long-message.json` | The same overlong `message` dropped in `targets` form, keeping `outcome: "revoked"`. |
| `SHA256SUMS` | Checksums for this README and every JSON case. |

Regenerate from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_incomplete_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
