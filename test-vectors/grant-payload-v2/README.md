# Grant payload and card vectors, v2

All agents, accounts, devices and repositories are invented. The
[contract](../../docs/contracts/grant-payload-v2.md) defines the signed bytes
and the card. Group digests are placeholders. These vectors do not check record
signatures, group membership, or whether a guard would allow the grant.

| File | Content |
| --- | --- |
| `valid.json` | A one-row repository use grant, mixed and actions-only rows on one card, a 37-row bot and repository migration batch, and a version 2 payload with only actions-only rows. The renders include the expert view. |
| `refusals.json` | The carrying record facts, payload bytes and exact `{code, field}` for invalid inputs. |
| `SHA256SUMS` | SHA-256 of both JSON files and this README. |

Decode `payload_utf8` as a JSON string, then UTF-8 encode its value without
adding a newline. Pass `record` as the carrying record facts. For a valid
payload, render with the `renders` entry's `names` and compare the resulting
JCS bytes to the UTF-8 bytes of its `card_jcs` string.

The v1 corpus's `wrong-kind` case records a v1-only reader's refusal of v2.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_payload_v2_vectors --locked
```

Append `-- --check` to compare without writing.
