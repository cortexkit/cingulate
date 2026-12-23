# Repository owner vectors, v1

GitHub gives Enterprise Managed Users account names of the form `<name>_<code>`,
where `<code>` is 3–8 lowercase letters or digits and the whole owner is at most
39 characters. Since `cingulate-grant` 0.4.1 a repository key's owner may have
that suffix; owners without it follow the earlier rule unchanged. The
[contract](../../docs/contracts/grant-payload-v1.md) defines the signed bytes
and the card. These vectors do not check record signatures, group membership,
or whether a guard would allow the grant. Older vector folders are unchanged.

| File | Content |
| --- | --- |
| `valid.json` | One `grant-payload/v1` use row for `github:anna_acme/tools`, with its canonical bytes, carrying record facts and rendered card. |
| `refusals.json` | Refusals for the owners `anna_`, `_acme`, `anna_ac`, `anna_acmeacmea`, `anna_ac-me` and `anna_acme_x`, each with the carrying record facts, payload bytes and exact `{code, field}`. |
| `SHA256SUMS` | SHA-256 of both JSON files and this README. |

Decode `payload_utf8` as a JSON string, then UTF-8 encode its value without
adding a newline. Pass `record` as the carrying record facts. For a valid
payload, render with the `renders` entry's `names` and compare the resulting
JCS bytes to the UTF-8 bytes of its `card_jcs` string.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_repository_owners_vectors --locked
```

Append `-- --check` to compare without writing.
