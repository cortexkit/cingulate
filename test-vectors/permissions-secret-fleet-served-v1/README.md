# Fleet secret Permissions served frames, v1

These frames record what Approvals actually serves on the operator route when
the Credential Vault lists and revokes fleet and local secret permissions. The
real `permissions.list_all` and `permissions.revoke` handlers produced them from
the vault recordings in [`inputs/`](inputs/): `cases.json` from provider tag
`permissions-secret-fleet-v1` and `removals.json` from provider tag
`secret-fleet-readers-v1.1`, both recorded from the provider's real handlers.

A fake vault answers each `permissions.list` and `permissions.revoke` with the
recorded bytes, and a fake Connected Devices reports every listed fleet grant
`applied` on the vault's computer (`My Computer`), whose machine ID is
`0000000000000000000000000000000a` in `cases.json` and
`0000000000000000000000000000000b` in `removals.json`. The requests and replies use the
[`permissions-fleet-v1`](../permissions-fleet-v1/) served-vector shape: `tag`,
`method`, `now_ms`, `request`, `route` (the paired phone) and `reply` or
`error`.
The recorded frames are served with the vault declaring `grant-revoke/v1` and
`grant-revoke-fleet/v1`, so shared rows that can be removed on all computers carry
`fleet.revoke_all: true` (omitted in the replay's `permissions/v1`-only run).

| File | What Approvals serves |
|---|---|
| `list-all.json` | `permissions.list_all {}`: local rows unchanged, fleet rows joined `applied` on this computer. |
| `list-all-agent.json` | `permissions.list_all {agent_id}` for `agent_example_a`. |
| `revoke-targets-this-computer.json` | `permissions.revoke` of the head-only fleet row in the `targets` form, and the listing after it (`list_after`). |
| `revoke-legacy.json` | The same revoke in the legacy `{module, id}` form. |
| `revoke-repeated.json` | The legacy revoke again, once the row is gone: `already_gone`. |
| `revoke-local.json` | `permissions.revoke` of the local `sudo` row in the `targets` form, without `grant_id`, and the listing after it. |
| `revoke-local-legacy.json` | The same local revoke in the legacy form, and the listing after it. |
| `non-home-list-and-revoke.json` | The `fleet-not-home` vault's listing, and the `targets` revoke of its fleet row (`revoke`). |
| `non-home-revoke-legacy.json` | The `fleet-not-home` legacy revoke, and the empty listing after it. |

## Changes since the permissions-secret-fleet-served-v1 tag

To be tagged `permissions-secret-fleet-served-v1.1`. The two non-home frames
now use `removals.json` from the vault's tagged `secret-fleet-readers-v1.1`
inputs. The listed grant targets machine `0000000000000000000000000000000b`,
distinct from the federation member `fed-computer:0000000000000000000000000000000a`.
The recorded times, grant ID and record digest changed, but the row ID and
row key, revoke outcomes and empty listing after revoke did not. The other
frames still use `permissions-secret-fleet-v1` and are unchanged.

`crates/cingulate-vectors/tests/permissions_secret_fleet.rs` replays the inputs
and compares every frame byte for byte:

```sh
cargo test -p cingulate-vectors --locked --test permissions_secret_fleet -- --nocapture
```

After a deliberate change to what Approvals serves, rewrite the frames and
`SHA256SUMS` with `CK_EMIT_SERVED_FRAMES=1` on the same command, then review the
diff. `SHA256SUMS` lists every file in this folder except itself and
`inputs/`, which has its own; `crates/cingulate-vectors/tests/pins.rs` pins both.
