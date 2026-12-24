# Payloads of a "Don't allow", v1

All agents, computers, accounts and websites are invented. The contract
[deny-payload/v1](../../docs/contracts/deny-payload-v1.md) defines the signed
bytes, the card and the question whether a refusal covers a request. These samples
do not check record signatures.

| File | Content |
| --- | --- |
| `valid.json` | Payloads with their cards. Each row of a card has its sentence in `line`. |
| `refusals.json` | Payloads that are refused, each with the record's facts and the exact `{code, field}`. |
| `covers.json` | Questions and answers: the `rows` of a refusal, a `request`, and `yes`, `no` or `cannot_tell` in `covers`. |
| `SHA256SUMS` | SHA-256 of the three JSON files and this README. |

**Payloads.** Decode `payload_utf8` as a JSON string, then UTF-8 encode its value
without adding a newline. A refusal may instead give `payload_hex` (decode hex to
raw bytes) or `payload_repeat` (repeat the UTF-8 bytes of `utf8` exactly `count`
times). Pass `record` as the carrying record's facts. For a valid payload, render
with the `names` of each entry in `renders`, write the card as canonical JSON
([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)), and compare its bytes with the UTF-8 bytes of `card_jcs`.

**Questions.** `rows` are the rows of a valid payload, so an implementation can put
them into a payload with any ID, issuer and computers. **Replay every case.** An
implementation that answers `no` where the sample says `yes` or `cannot_tell` lets
something through that a person has forbidden. The names of the cases about
resources read `<refused> / <requested>`.

```sh
cargo run -q -p cingulate-vectors --example generate_deny_payload_vectors --locked
```

Append `-- --check` to compare without writing.
