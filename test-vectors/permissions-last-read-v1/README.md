# Last-read permissions, v1 (0.70.0)

The real Approvals handler runs against a fake daemon, a Service Connections
holder (`plexus`), and a scratch store. All names, addresses and IDs are
invented. See [permissions/v1](../../docs/contracts/permissions-v1.md#permissions-last-read-0700)
and [grant-revoke/v1](../../docs/contracts/grant-revoke-v1.md#removing-a-last-read-permission-0700).

Each recorded request includes the route, request body, reply, and any
`operator.confirm` request and answer. `permissions.revoke` is the ordinary
confirmation (silent on trusted routes); `permissions.unblock` is the device
check shown as “Verify it's you”. `published` lists the durable events in order.
Shared rows of this holder carry `fleet.revoke_all: true` in live and `last_read`
listings because it provides `grant-revoke-fleet/v1` and `grant-revoke/v1` and the
message bus is listed.

| File | What it shows |
| --- | --- |
| `stopped-phone.json` | A paired phone reads a holder while it runs, then reads it after it stops. An allow, a “Don't allow”, a pending revoke and a shared row with named computers appear under `last_read`. The same request without the feature has no rows. The `agent_id` view shows only matching rows. |
| `stopped-local-desktop.json` | The same listing sequence on the local Desktop route. |
| `row-words.json` | Three invented holders list rows with words. Approvals writes phrases for its own problem and removal note; the third holder's words still reach the app after it stops. |
| `empty.json` | An empty successful read produces `last_read.grants: []` while the holder is unreachable. |
| `never-read.json` | A durable holder that was never read has no `last_read`. |
| `non-durable.json` | A previously read holder without `grant-revoke/v1` has no `last_read`. |
| `revoke-allow-phone.json` | A paired phone removes a remembered allow with `{module,id}`: ordinary confirmation and `pending`. It then sees `revoke_pending`, a confirmation that hides the remembered row, and a live read after restart. |
| `revoke-allow-local-desktop.json` | The same single-row allow removal on the local Desktop route. |
| `revoke-allow-targets.json` | The `targets` form removes a remembered allow with ordinary confirmation and `pending`. |
| `revoke-deny.json` | Removing a remembered “Don't allow” asks for the device check; the event carries `check: "device"`. |
| `revoke-shared-this-computer.json` | A shared row is checked against its remembered fleet identity and removed on this computer only. |
| `revoke-shared-all-computers.json` | A shared row is checked against its remembered fleet identity and queued for all computers. |
| `revoke-shared-row-changed.json` | A wrong fleet grant id gives `row_changed` before any confirmation or event. |
| `revoke-unknown-single.json` | An unremembered id in `{module,id}` asks for the device check and queues the revoke. |
| `revoke-unknown-targets.json` | An unremembered id in `targets` asks for the device check but still answers `module_unreachable` and queues nothing. |
| `SHA256SUMS` | Checksums for this README and every JSON case. |

Regenerate from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_last_read_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
