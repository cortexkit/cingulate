# Permissions for emails and websites, v1

All agents, computers, accounts and websites are invented. The contracts
[grant-payload/v1](../../docs/contracts/grant-payload-v1.md) and
[grant-payload/v2](../../docs/contracts/grant-payload-v2.md) define the signed
bytes, the card and the sentences. These samples do not check record signatures
or whether a guard would allow the permission.

| File | Content |
| --- | --- |
| `valid.json` | Payloads with every form of an `email` and a `website` key, in both versions and with several holders, and payloads of the older kinds. Each has its card and its sentences. |
| `refusals.json` | Keys and labels that are refused, each with the record's facts, the payload bytes and the exact `{code, field}`. Many of the keys are spellings that a browser or a mail program would repair. |
| `SHA256SUMS` | SHA-256 of both JSON files and this README. |

Decode `payload_utf8` as a JSON string, then UTF-8 encode its value without
adding a newline. Pass `record` as the carrying record's facts. For a valid
payload, render with the `names` of each entry in `renders`. Write the card as
canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) and compare its
bytes with the UTF-8 bytes of `card_jcs`. Compare the sentences, one for each row in
payload order, with `lines`. `full` names every person-facing thing and
`empty` nothing. The ability `browser` keeps its fixed name in both.

The cases that start with `older-` hold no email or website. They show the
sentences for payloads that could be signed before. The two cases that start with
`line-leaves-out-` show what a sentence of more than 400 characters leaves out.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_places_vectors --locked
```

Append `-- --check` to compare without writing.
