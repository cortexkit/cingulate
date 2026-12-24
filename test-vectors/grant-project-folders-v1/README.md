# Project folders on Windows, v1

Since `cingulate-grant` 0.6.1 a permission's `holder` of kind `project` and a
refusal's project holder can name a folder on Windows beside the `/` folders they
named before. A signed folder has one spelling: a capital drive letter (`C:\…`,
also a whole drive `C:\`) or a network share (`\\server\share\…`), with plain
parts separated by `\` and no `.`, `..`, device prefix, stream colon or trailing
`\` other than in `C:\`. The decoder repairs nothing. The contracts
[grant-payload/v1](../../docs/contracts/grant-payload-v1.md) and
[deny-payload/v1](../../docs/contracts/deny-payload-v1.md) define the signed
bytes, the cards, the sentences and what a refusal covers. All folders and names
are invented. These samples do not check record signatures.

| File | Content |
| --- | --- |
| `valid.json` | Five project folders — a `/` folder, a drive's folder, a whole drive `C:\`, a network folder and a folder with a space and an umlaut — each with one permission and one refusal, and a `covers` list for what a refusal covers. |
| `refusals.json` | Folder spellings that are refused in a permission (`grant-payload/v1`) and in a refusal payload (`deny-payload/v1`), each with the record facts, `payload_utf8` and the exact `{code, field}`. |
| `SHA256SUMS` | SHA-256 of both JSON files and this README. |

**Permissions and refusals.** Each entry of `cases` has `case`, `project_root`,
`permission` and `refusal`. In each of `permission` and `refusal`, decode
`payload_utf8` as a JSON string and UTF-8 encode its value without adding a
newline. Pass `record` as the carrying record's facts (`RecordFacts` for a
permission, `DenyRecordFacts` for a refusal); `payload_digest` is the SHA-256 of
the payload bytes and equals `record.payload_digest`. `row_key` is the derived
row key of the single row. `renders` gives the card (`card_jcs`, canonical JSON
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) and the row's sentence
(`line`) for two `names` sets: `full` names the project "Demo" and the computer,
and `empty` names nothing, so the folder itself shows in the sentence.

**Refused folders.** Each case of `refusals.json` gives `payload_kind`:
`grant-payload/v1` is decoded by the permission decoder and `deny-payload/v1` by
the refusal decoder. Both refuse with `invalid_field` at
`rows[0].holder.project_root`.

**What a refusal covers.** `covers` in `valid.json` lists questions in the form of
`deny-payload-v1`: `rows` are the rows of a valid refusal payload (its one row is
held by a project), `request` is one `AccessRequest` (`project_root` is left out
when the request names none), and `covers` is the expected answer `yes`, `no` or
`cannot_tell`. Two Windows folders match ignoring case, also a small drive letter
in the request's folder; `/` folders compare byte for byte. A request folder that
is not one plain absolute folder gives `cannot_tell`, never `no`. **Replay every
case**, and treat `cannot_tell` like `yes` in a guard.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_project_folders_vectors --locked
```

Append `-- --check` to compare without writing.
