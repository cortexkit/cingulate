# Fleet secret Permissions inputs

Recorded from the provider's real handlers:

| File | Provider tag | SHA-256 |
|---|---|---|
| `cases.json` | `permissions-secret-fleet-v1` | `c43311f15f125632a63a6eea1eede10076900637c5300e01a746e15c2f35680b` |
| `removals.json` | `secret-fleet-readers-v1` | `22d19cd146e3f33d1d950da1ca60fea2685cb8e24eb5eb6d7bfe92de6913e3dc` |

Both are the tags' bytes, unchanged, and hold invented test data only. The
provider's `SHA256SUMS` for `cases.json` has SHA-256
`8640ddc581ef91f16c39a0bfacad9caa75b06c124c82fa10e10001369664393c`.
`removals.json` is the same file as `../../secret-fleet-readers-v1/removals.json`.

`cases.json` holds the vault's `permissions.list` and `permissions.revoke`
requests and replies: fleet secret grant rows for an agent, the agent with its
workers, and a flow, beside local `sudo` and SSH signing rows. Only the
`fleet-not-home` vault of `removals.json` is replayed here: its
`permissions.list` reply and the `permissions.revoke` that follows.

`SHA256SUMS` lists every file in this folder except itself.
