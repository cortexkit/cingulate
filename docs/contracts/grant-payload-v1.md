# grant-payload/v1: signed grant facts and the grant card

Vectors: [`grant-payload-v1`](../../test-vectors/grant-payload-v1/),
[`grant-places-v1`](../../test-vectors/grant-places-v1/) for emails, websites and
the sentences, and [`grant-project-folders-v1`](../../test-vectors/grant-project-folders-v1/)
for project folders on Windows.
The key words MUST, MUST NOT and MAY are normative.

For action groups, see [grant-payload/v2 (0.47.0)](grant-payload-v2.md). For what a
person doesn't allow, see [deny-payload/v1](deny-payload-v1.md).

## Roles

The guard mints the payload and carries it in a `fleet-grant/v1` record. The
approval surface verifies the record and renders the card from the exact
payload bytes it asks the person to sign. A refusal, timeout or absence of an
answer MUST NOT grant access. The decoder does not verify the record signature.

The enforcing guard MUST check each action's definition digest, label and
effect against its own vocabulary and recompute each resource label from its
key. (The decoder itself checks the labels of `email` and `website`.) Before it
applies a permission, the guard MUST ask whether a
[refusal covers the request](deny-payload-v1.md#does-a-refusal-cover-a-request). `keep_existing`
asks the person to keep, as signed permissions, what they had allowed before. Two
modules use it: the credential vault once, when it changes over to signed permissions,
and Service Connections when a computer joins the person's other ones. The guard MUST
refuse a row for anything that wasn't allowed before. The vault refuses such a record as
`keep_existing_not_covered`, also while no change-over is in progress. These
are guard checks, not payload decoder checks.

## Canonical bytes and record checks

The payload MUST be a UTF-8 JSON object encoded with the JSON Canonicalization
Scheme ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)). The byte limit is
65,536. The record's `payload_digest` MUST be the lowercase hexadecimal SHA-256
of exactly those bytes. Duplicate object members and unknown members at any
level are not allowed.

The decoder checks size, JSON parsing and byte equality with canonical
re-serialization first. It then checks the digest, grant ID and computer list
against the verified record, and finally checks grammar, limits and ordering.
It stops at the first failure. A value of the wrong JSON type cannot be compared
with the record and is reported as an invalid field.

| Code | Field | Condition |
| --- | --- | --- |
| `payload_too_large` | `$` | Byte limit exceeded. |
| `invalid_json` | `$` | JSON or UTF-8 cannot be decoded. |
| `payload_not_canonical` | `$` | Re-serialization does not reproduce the input, including for duplicate members. |
| `payload_digest_mismatch` | `payload_digest` | Digest differs from the carrying record. |
| `grant_id_mismatch` | `grant_id` | Grant ID differs from the carrying record. |
| `computers_mismatch` | `computers` | The computer list differs from the carrying record, including its order. |
| `invalid_field` | offending path | Unknown, missing or invalid field or array entry. |

Field paths use dots for identifier member names and zero-based brackets for
array indices, for example `rows[2].actions[0].label`. Other member names use a
JSON string in brackets; `$` means the root. An ordering or duplicate error
points to the second of the first out-of-order or equal adjacent pair (its `id`
for actions, the array element itself otherwise).

## Payload

| Member | Required value |
| --- | --- |
| `kind` | `grant-payload/v1`. |
| `grant_id` | Exactly 32 lowercase hexadecimal digits, equal to the record's `id`. |
| `issuer` | Guard module ID matching `[a-z][a-z0-9-]{0,63}`. |
| `decision` | `install`, `use`, `install_and_use` or `keep_existing`. |
| `rows` | 1–64 rows, sorted by derived `row_key`, distinct by that key. |
| `computers` | 1–64 distinct, sorted machine IDs of exactly 32 lowercase hexadecimal digits. MUST equal the record's `computers`; there is no `fleet` wildcard. |
| `expires_at_ms` | `null` for until revoked, or an integer in `0..=2^53−1` strictly greater than the record's `issued_at_ms`. |
| `replaces` | 0–16 distinct, sorted grant IDs of exactly 32 lowercase hexadecimal digits. Lives in the payload, not the record. |

Every sorted array uses raw UTF-8 byte order and compares distinctness by raw
bytes, without Unicode normalization.

Each row contains `holder`, `subject` and `actions`. Only `resource` can be
omitted: absence means access to the whole subject, and JSON `null` is not a
substitute for absence.

| Member | Required value |
| --- | --- |
| `holder` | One of `{kind: "agent", agent_id}`, `{kind: "project", project_root}`, `{kind: "package", name}` or `{kind: "computer"}`. `agent_id` and `name` are stable strings as defined below. `project_root` is at most 1,024 UTF-8 bytes and contains no NUL. It starts with `/` or, since `cingulate-grant` 0.6.1, is a Windows path in one spelling ([Project folders](#project-folders)). |
| `subject` | `{kind, id}`. Kind is `bot`, `connection`, `package`, `ability` or `credential`. `id` is the guard's stable string. A bot ID MUST match `github_app:[1-9][0-9]{0,19}`, not a slug; a credential ID MUST have prefix `credential:` or `category:` with a nonempty suffix. |
| `resource` | `{kind, key, label}`. Kind is `repository`, `account`, `mail_domain`, `host`, `folder` or `target`, and since `cingulate-grant` 0.6.0 [`email` or `website`](#emails-and-websites). `key` is a stable string, except for these two. A repository key MUST match `github:[a-z0-9][a-z0-9-]{0,38}(_[a-z0-9]{3,8})?/[a-z0-9._-]{1,100}` with the whole owner at most 39 characters, not a numeric repository ID. Renaming or transferring the repository requires a new card. |
| `actions` | 1–32 `{id, definition_digest, label, effect}` entries. `id` is 1–128 UTF-8 bytes; entries are sorted by ID and distinct by ID. `definition_digest` is exactly 64 lowercase hexadecimal digits. `effect` is `read`, `change` or `send`. |

A stable string is 1–256 UTF-8 bytes. A `label` is 1–120 Unicode scalar values.
Both MUST NOT contain control characters, line or paragraph separators
(`U+2028`, `U+2029`), or bidi controls (`U+061C`, `U+200E`–`U+200F`,
`U+202A`–`U+202E`, `U+2066`–`U+2069`).

**An action's `label` is for people, its `id` for programs.** The label stands word for
word in the sentence that the person signs and later reads on the Permissions page. So a
[refusal](deny-payload-v1.md) says "Use “Read wiki structure”" and not "Use
read_wiki_structure"; the `id` keeps the real name. In a permission, the real name
belongs in the label if the readable one comes from somebody else, such as an MCP
server, because that one could hide what the tool does. Guards and apps can compare a
permission's label letter by letter, so a new wording doesn't count on computers and
apps that know only the old one.

The optional `_[a-z0-9]{3,8}` suffix on a repository owner admits GitHub Enterprise Managed User logins, which GitHub forms by appending an underscore and the company's 3–8 character short code to the account name while keeping the 39-character login limit (cingulate-grant 0.4.1). Derived row keys and `valid_row_key` apply the same repository key rule.

### Emails and websites

Since `cingulate-grant` 0.6.0. The `key` has one of these forms, and `label` MUST be
the text beside it, character for character:

| Kind | `key` | `label` |
| --- | --- | --- |
| `email` | `exact:anna@example.com` | anna@example.com |
| | `domain:example.com` | anyone at example.com |
| | `anyone` | anyone |
| `website` | `site:https://www.example.com` | www.example.com only |
| | `domain:example.com` | example.com and everything below it |
| | `public` | all public websites |

The function `resource_label` gives the label for a key. Use it and never write the
text yourself. The label is signed like every other, and another text is refused at
`rows[i].resource.label`. It may be longer than 120 characters, and the key longer
than 256 bytes.

A permission covers no more than its label says, and the guard keeps to that:

- `exact:` is this one address. Case doesn't matter; another spelling before the `@`,
  such as one with `+x`, is another address.
- `domain:` of kind `email` is every address at exactly this domain. An address at
  `mail.example.com` isn't "anyone at example.com".
- `domain:` of kind `website` is the domain and everything below it.

A [refusal](deny-payload-v1.md#emails) with the same key is read more widely: when in
doubt, it covers the request.

A key has exactly one spelling. The decoder repairs nothing that a browser or a mail
program would repair, and refuses it at `rows[i].resource.key`:

- **Domain:** 1–253 characters in at least two labels, separated by dots. A label has
  1–63 lowercase ASCII letters, digits and hyphens, with no hyphen at either end.
  Write other alphabets in Punycode. No dot at the end. No IP address: a browser reads
  `example.1` and `0x7f.1` as one, so the last label MUST NOT be a decimal number or
  one that starts with `0x`. Neither `localhost` nor a name below it.
- **Address:** 3–254 printable ASCII characters with exactly one `@`, something before
  it and a domain after it. No space, `"`, `,`, `;`, `<` or `>`. The part before the
  `@` keeps its case; the domain is lowercase. An address with a quoted part, or with
  other than ASCII characters, can't be written, so such a permission stays on one
  computer.
- **Site:** `https://` or `http://`, a domain, and optionally `:` and a port from 1 to
  65535 without leading zeros. The scheme's own port is left out. No path, user name,
  query or fragment. The label leaves out the scheme only for `https` without a port;
  otherwise it shows the whole origin: "http://www.example.com only".

The decoder doesn't know whether a website is public. The guard decides that.
A decoder before 0.6.0 refuses both kinds at `rows[i].resource.kind`. So a guard files
a card with one only when `catalog.list` advertises `grant-places/v1` for Cingulate
(0.78.0). An app with an older decoder can't read such a card; the person then answers
on another device.

### Project folders

`project_root` is at most 1,024 UTF-8 bytes and contains no NUL. A path with `/`
follows the rule it always had. Since `cingulate-grant` 0.6.1 a project on a Windows
computer can be named too. The decoder looks only at the text, never at the system
it runs on, and stores the folder unchanged.

| Form | Accepted | Refused |
| --- | --- | --- |
| macOS, Linux | Everything that starts with `/`, for example `/work/demo`. | |
| Windows drive | One capital letter, `:\` and parts separated by `\`, for example `C:\Users\zoe\demo`; also a whole drive, `C:\`. | A lowercase letter (`c:\demo`); `C:`; `C:demo`; `C:/demo`; a second colon inside a part. |
| Windows network share | `\\server\share` and parts after it, for example `\\server\share\demo`. | An empty or missing server or share (`\\server`); a colon in server or share; device paths (`\\.\…`, `\\?\C:\demo`). |
| Both Windows forms | | `/` in a part; a part that is empty, `.` or `..` (`C:\a\..\b`); a `\` at the end, except in `C:\` (`C:\demo\`). |

A signed folder has one spelling, and the decoder repairs nothing. Every form in
the refused columns, and a folder over 1,024 bytes, is refused with `invalid_field`
at `rows[i].holder.project_root`.

### Row key

The row key is derived, never sent in the payload:

```text
<holder>|<subject.kind>:<escaped subject.id>|<resource>
```

The holder is `agent:<escaped agent_id>`, `project:<escaped project_root>`,
`package:<escaped name>` or `computer`. The resource segment is
`<resource.kind>:<escaped resource.key>` or the unescaped `*` when absent.
Escape each free-form component in one pass: `%` becomes `%25`, `|` becomes
`%7C` and `*` becomes `%2A`. Other characters are unchanged. This keeps row
identity distinct even when IDs contain separators or two resource kinds use
the same key. A removal uses this same derived key. For example:

```text
agent:agent-cedar|ability:browser|website:domain:example.com
```

For a Windows `project_root` (since `cingulate-grant` 0.6.1), `\` and `:` are among
the other characters: neither is escaped, and `valid_row_key` accepts them. Two
spellings of one Windows folder that differ only in case still have different row
keys. A guard always writes the folder as Agents and Projects gives it, so that
one project has one key. For example:

```text
project:C:\Users\zoe\demo|ability:browser|website:domain:example.com
```

## Rendering

Rendering produces structured facts, not locale-formatted dates or numbers.
The card has the following snake_case members:

| Member | Value |
| --- | --- |
| `title` | The fixed English title for the decision (below). |
| `decision` | The payload's decision. |
| `rows` | In payload order: `{holder, subject, resource, reads, changes, sends, row_key}`. `holder` and `subject` each have `{id, name, name_source}`. `resource` is `{key, label}` or `null` for the whole subject. `reads`, `changes` and `sends` hold action labels grouped by effect, in payload order within each group. |
| `computers` | In payload order: `{machine_id, short_id, name, name_source, clash}` for every listed computer. |
| `expires_at_ms`, `replaces` | Copied from the payload. |
| `expert` | `{issuer, grant_id, rows}`; each expert row has `{row_key, actions}` in payload order, each action `{id, definition_digest}`. |

| Decision | Title |
| --- | --- |
| `install` | Install this? |
| `use` | Allow this access? |
| `install_and_use` | Install and allow this access? |
| `keep_existing` | Keep what your bots can do today? (all rows have `subject.kind: "bot"`); Keep these permissions? (otherwise, since `cingulate-grant` 0.4.0) |

Names are not supplied by the payload. The caller supplies authority lookups
by machine ID, agent ID, project root, package name and subject ID, with each
entry carrying `{name, source}`. Computers use the paired devices or fleet
directory (`paired` or `fleet`); agents and projects use their directory;
package and subject names come from the authoritative catalog. The supplied
`source` is copied into `name_source`. A missing name renders as the raw ID
with `name_source: "unknown"`, except that a computer renders as
`Unknown computer ‹short id›`. A `computer` holder always renders as
`{id: "computer", name: "This computer", name_source: "fixed"}`. It holds the
grant on each listed computer, not just on the device showing the card.
Since `cingulate-grant` 0.6.0 the subject `ability` with the ID `browser` always
renders as `{id: "browser", name: "Browser", name_source: "fixed"}`, whatever name
the caller supplies.

The `short_id` is the shortest prefix of at least eight hexadecimal digits
that no other listed computer shares. `clash` is true if another listed
computer has the same rendered name, after applying fallbacks.

The simple view shows the title, each row's holder, subject, resource and the
reads, changes and sends as plain lines, plus the computers and duration.
Advanced adds action detail and expert adds the expert facts. Levels may add
detail; they MUST NOT hide a fact shown at a simpler level. Implementations
must match the vector card outputs byte for byte as canonical JSON.

### One sentence for each row

Since `cingulate-grant` 0.6.0. The function `permission_lines` takes the payload and
the same names as the card. It gives one sentence for each row, in payload order, so
that every app shows the same words for what a person signs. The card itself doesn't
contain them and stays as it was.

- "Cedar may send email with Gmail to anna@example.com."
- "Cedar may browse on example.com and everything below it."
- "Everybody in Garden may read notes with Example Notes."
- "Cedar may use the secret github-token, sent only to api.github.com/repos."

A sentence has these parts:

1. The holder: an agent's or a package's name, "Everybody in ‹project›", "This
   computer", or in a [grant-payload/v2](grant-payload-v2.md) "‹agent› and its
   workers" and "The automation ‹flow_id›".
2. "may", and the labels of the row's groups and actions, each with a lowercase first
   letter, joined with commas and "and". Since `cingulate-grant` 0.6.1 those with the
   effect `read` come first, then `change`, then `send`, and otherwise they keep the
   payload's order. If one of several has more than three words, a comma stands before the
   "and", and if it's the last one, also after it: "Cedar may read, and change things
   after asking you, with Example Notes."
3. "with ‹subject›". It is left out for the ability `browser`. For a secret, "use the
   secret ‹name›" stands in place of 2 and 3. For a login that is also for signing in,
   since `cingulate-grant` 0.6.6, "sign in to ‹websites› with the secret ‹name›" stands in
   place of 2, 3 and 5.
4. The resource's label, after "to" for `email` and after "on" for every other kind.
5. For a subject with a destination, a comma and the card's `destination_line` with a
   lowercase first letter: ", sent only to api.example.com/v1".

A sentence has at most 400 characters. A longer one is shortened in this order, each
step only if the one before isn't enough:

1. It names fewer labels and says how many are missing: "Cedar may read email, search
   email and 6 more with Gmail to anna@example.com."
2. It names one label and fewer destinations, again with the number.
3. It cuts the names of the holder and the subject to 60 characters, and tries the
   steps above again.
4. It cuts the one label, then shorter names, then the one destination.

A cut text ends in "…". The resource is always complete. A character that a label may
not contain is shown as `U+FFFD` when it comes from a name.

The sentences don't replace the card. They mention neither the computers nor how long
the permission counts nor an automation's HTTP methods.
