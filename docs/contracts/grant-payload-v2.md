# grant-payload/v2: action groups (0.47.0)

Vectors: [`grant-payload-v2`](../../test-vectors/grant-payload-v2/) and
[`grant-card-v2`](../../test-vectors/grant-card-v2/). The key words MUST, MUST NOT
and MAY are normative.

Version 2 is [grant-payload/v1](grant-payload-v1.md) with one addition: a row
can name **action groups** instead of, or as well as, single actions. A group
is a named set of actions that the issuing guard's vocabulary defines, such as
everything a bot can read. One row then lists a few groups, not dozens of
actions, so a large existing permission set fits one card.

Everything that version 1 says applies unchanged unless this document says
otherwise: roles, canonical bytes, record checks, refusal codes, limits, row
keys, names and rendering levels. That includes the resource kinds
[`email` and `website`](grant-payload-v1.md#emails-and-websites) and the
[sentence for each row](grant-payload-v1.md#one-sentence-for-each-row), both since
`cingulate-grant` 0.6.0, with samples in
[`grant-places-v1`](../../test-vectors/grant-places-v1/).

## Why a new kind

Version 1 readers refuse unknown members at every level. A version 1 reader
given a group row would refuse it with `invalid_field` at a path that doesn't
explain the cause. A new `kind` makes an older reader refuse at `kind`
instead. Readers ship before any guard mints a version 2 payload.

## Payload

| Member | Change from version 1 |
| --- | --- |
| `kind` | `grant-payload/v2`. |

All other payload members are unchanged.

A version 2 row contains `holder`, `subject` and at least one of `actions` and
`groups`. `resource` stays optional, as in version 1. When present, `actions`
and `groups` are non-empty; an empty array is not a substitute for absence.

| Member | Required value |
| --- | --- |
| `actions` | Optional. As in version 1: 1–32 entries. |
| `groups` | Optional. 1–8 `{id, digest, label, effect}` entries, sorted by `id` and distinct by `id`. `id` is a stable string of 1–128 UTF-8 bytes. `digest` is exactly 64 lowercase hexadecimal digits. `label` follows the version 1 label rule. `effect` is `read`, `change` or `send`. |

A group has exactly one effect. A guard that needs actions of several effects
defines one group for each effect, so the card always shows which lines can
change things or speak for the person.

The payload doesn't list a group's members. The group's `digest` binds the
exact member set: the issuing guard's vocabulary defines the group's members
and how its digest is computed. A guard finds a group by its `id` and `digest`
together, across every vocabulary version it carries, as it does for actions.
The card shows the group's label and effect.

A version 1 payload MUST NOT contain `groups`. A reader that supports version 2
also decodes version 1 payloads exactly as before.

### Repository keys

A repository `resource.key` MUST match
`github:[a-z0-9][a-z0-9-]{0,38}(_[a-z0-9]{3,8})?/[a-z0-9._-]{1,100}` with the
whole owner at most 39 characters, not a numeric repository ID. Derived row keys
and row-key checks (`valid_row_key`, Permissions `fleet.row_key`) apply the same
repository key rule. The optional `_[a-z0-9]{3,8}` suffix admits GitHub
Enterprise Managed User logins, which GitHub forms by appending an underscore
and the company's 3–8 character short code to the account name while keeping
the 39-character login limit (cingulate-grant 0.4.1). Vectors for these owners
are in [`grant-repository-owners-v1`](../../test-vectors/grant-repository-owners-v1/).

### Refusal paths

The following paths report `invalid_field`:

| Condition | Field |
| --- | --- |
| Unsupported `kind` | `kind` |
| Neither `actions` nor `groups` in a version 2 row | `rows[i]` |
| `groups` in a version 1 row, or invalid `groups` array type or length in version 2 | `rows[i].groups` |
| Invalid `actions` array type or length, when present | `rows[i].actions` |
| Duplicate or out-of-order group | `rows[i].groups[j].id`, for the second member of the offending pair |
| Invalid group member | `rows[i].groups[j].id`, `.digest`, `.label` or `.effect` at the offending member |

## Guard checks

The enforcing guard MUST expand each group from its own vocabulary, recompute
the digest over the members, and refuse the grant if the group ID is unknown or
the digest, label or effect differs. A group grants exactly the members in the
guard's definition matching that ID and digest, never a later or wider set.
These are guard checks, not decoder checks, as for actions in version 1.

## Rendering

The card is the version 1 card with these additions:

- Each group's `label` is listed in its row's `reads`, `changes` or `sends`,
  by the group's `effect`. Within each effect, group labels come first in
  payload order, then action labels in payload order.
- A row that has groups adds `groups`: in payload order, `{label, effect}`.
  A row without groups omits the member, so a version 1 payload renders
  byte for byte as before.
- Each expert row with groups adds `groups`: in payload order, `{id, digest}`.
  Expert rows without groups omit it, and `actions` is `[]` for a row that has
  only groups.

The simple view shows each group as one plain line, as it shows an action
label. Apps don't expand a group from their own data.

## Cards and client features

Cingulate shows a grant card whose payload is version 2 only to an operator
surface that declares `grant-card-groups` in `clientFeatures`, in addition to
`grant-card`. It hides the card from other surfaces exactly as it hides grant
cards from a surface without `grant-card`. Version 1 cards are unaffected.

A requester may file a version 2 payload in `consent.request` once Cingulate
advertises `grant-payload-v2/v1`. The decoder accepts either kind and refuses
everything else with `invalid_field` at `kind`.

## Automation holders, secret subjects, and HTTP methods (0.50.0)

These additions are only valid in `grant-payload/v2`. A card using any of them
requires `grant-card-secrets` in addition to `grant-card`. If such a card also
contains action groups, it requires `grant-card-groups` as well. Earlier cards
retain the version-based rules above. File these rows only where `catalog.list`
advertises `grant-secrets/v1`.

### Automation holder

The closed holder is `{kind: "flow", machine_id, flow_id, install_id, version,
code_hash}`. `machine_id` is exactly 32 lowercase hex digits. `flow_id` and
`install_id` are 1–256 printable ASCII bytes. `version` is an integer from 1
through 2^53 − 1. `code_hash` is exactly 64 lowercase hex digits. The holder
part of its row key is:

```text
flow:<machine_id>:<escaped flow_id>:<escaped install_id>:<version>:<code_hash>
```

In each ID, escape only `%`, `|` and `*` as in version 1, plus `:` as `%3A`
in these flow parts. An ASCII space in either ID stays literal in the row key.
`version` is decimal without leading zeroes. A grant for one version,
computer, install, or code hash does not cover another. To move permission to a
new version, file the new holder with the old grant ID in `replaces`. Without
`replaces`, approval leaves the old row in effect until it expires or is revoked.

### Secret subject

The closed subject is `{kind: "secret", id, destination}` and can be held by an
agent, package, or flow. `id` is the secret name: 1–64 bytes, starting with an
ASCII alphanumeric, with ASCII alphanumerics, `.`, `_` or `-` after it. The
subject part of the row key is `secret:<escaped id>`; the destination is not
part of the key. `destination` is required here. It is forbidden on every
other subject except a flow-held `credential`; see
[Credential destinations](#credential-destinations-0550).
A `project` or `computer` holder with a secret subject is refused at
`rows[i].holder.kind`.

An agent holder on a secret row is `{kind: "agent", agent_id, workers}`.
`workers` is a required boolean: `false` covers only the named head; `true`
covers the head and workers whose verified parent is that head. `true` is
allowed only when `expires_at_ms` is `null`. On every other row, `workers`
is forbidden. A missing, non-boolean or forbidden `workers` is refused at
`rows[i].holder.workers`.

The holder part of the row key is `agent:<escaped id>` for `workers: false`
and all non-secret agent rows, and `agent+workers:<escaped id>` for
`workers: true`. Both forms use the version 1 agent ID escaping. A payload
MUST NOT include both coverages for the same agent ID and secret name:
worker coverage already includes the head. The pair is refused at the
later row's `rows[j].holder.workers`.

`destination` is closed and carries `kind` and `use`. It also requires
`machine_id` (32 lowercase hex digits) for `local_program` and forbids it
otherwise. The closed `use` shapes are:

| Destination `kind` | `use` |
| --- | --- |
| `agent_api_key` | `{host, path_prefix, location}` or `{rules: [{host, path_prefix}, …], location}`. Rules are strictly ascending by `host` and then `path_prefix`. Each may also have a [`port`](#ports-and-ip-addresses-0780) (0.78.0). |
| `site_login` | `{origin}` or `{origins: […]}`. Origins are strictly ascending and distinct after removing explicit default ports. |
| `local_program` | `{program: "sudo", use: "sudo_password", targets: [{user}, …]}`. |

Hosts, path prefixes, and origins follow the stored-scope grammar in
`aft-secret-rules` 0.74.0. `location` follows the vault statement grammar
Cingulate already enforces, including `authorization_basic:<user>`.

Local-program `targets` follow the vault's rules: 1–16 closed `{user}` objects
in strictly ascending order by the bytes of `user`, so no duplicates. Each
user is 1–64 bytes, case-sensitive, and uses only ASCII alphanumerics, `.`, `_`
or `-`; its first byte cannot be `-`. An invalid count is refused at
`rows[i].subject.destination.use.targets`, a duplicate or out-of-order entry
at `rows[i].subject.destination.use.targets[j]`, and an invalid user at
`rows[i].subject.destination.use.targets[j].user`.

A secret row has exactly one action from `secret-vocabulary-v1`: `id: "use"`,
`effect: "send"`, `label: "Use this secret"`, `definition_digest:
"68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"`, or for a
saved login [the one that also signs in](#signing-in-with-a-saved-login-0870).
Other actions refuse at `rows[i].actions`. `resource` and `groups` are forbidden on a
secret row. A guard may apply the grant only while the signed destination
equals the secret's current destination. A change stops existing grants from
applying (`destination_changed`) until new approval. Only standing approvals
are filed as fleet grants; once or session approvals remain local to the vault.

### Signing in with a saved login (0.87.0)

After a yes to `use`, the browser may fill in a saved login, but it asks again
before it presses the website's sign-in button. A permission can cover both, so
that the person is asked once. Its row then has this action **instead of** `use`:

```json
{"id": "sign_in", "effect": "send", "label": "Sign in with this login",
 "definition_digest": "18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630"}
```

- It is valid only when `subject.destination.kind` is `site_login` and the holder is
  an `agent` or a `package`. An automation keeps `use`: nobody is there who would be
  asked a second time.
- A row never has both actions, and a permission with `use` never grows into one with
  `sign_in`. Both have the same row key, so a new permission can replace the old one.
- `permission_lines` says "Cedar may sign in to https://login.example.com with the
  secret example-login."
- The library reads it since `cingulate-grant` 0.6.6. An older one refuses the payload
  at `rows[i].actions`, so an app that has it can only offer Decline. An app that shows
  such a card declares [`secret-sign-in`](consent-phone-v2.md#signing-in-with-a-saved-login-0870).
- A guard files it only when `catalog.list` advertises `secret-sign-in/v1` and
  [`consent.app_features`](consent-requester-v2.md) says that every app of the person
  declares `secret-sign-in`. Otherwise it files `use`.

[Samples](../../test-vectors/secret-sign-in-v1/README.md)

### Ports and IP addresses (0.78.0)

In both `agent_api_key` forms a rule may name a port, and its `host` may be an IP
address. `catalog.list` advertises this as `secret-rule-port/v1`. Wait for it before
you file such a rule, in a payload or in a vault statement.

```json
{"host": "nas.home.example", "path_prefix": "", "port": 8443, "location": "authorization_bearer"}
{"rules": [{"host": "192.0.2.10", "path_prefix": ""}, {"host": "2001:db8::1", "path_prefix": "", "port": 8443}], "location": "header:x-api-key"}
```

- `port` is an integer from 1 to 65535 beside `host` and `path_prefix`. Without it the
  rule is for 443. A written 443 is refused, and so are `null`, a string and a fraction,
  at `rows[i].subject.destination.use.port` or `….use.rules[j].port`.
- Rules are strictly ascending by `host`, then `path_prefix`, then port number, where
  a missing port counts as 443. Two rules that differ only in the port are two rules.
- An address has one spelling; IPv6 is written without brackets. `aft-secret-rules`
  decides which addresses a rule may name.
- `origin` and `origins` take neither.

**The port is part of what the person allows, so show it.** Write a rule as
`<host>[:<port>]<path_prefix>`, with an IPv6 address always in brackets. Compare the
line on your card byte for byte with `destination_line`:

- `Sent only to nas.home.example:8443/api`
- `Sent only to 192.0.2.10`
- `Sent only to [2001:db8::1]/v1`

A rule without a port keeps its bytes, digest and text. An older decoder refuses a
payload with a port or an address. See the
[samples](../../test-vectors/secret-rule-port-v1/README.md).

### HTTP methods

`methods` is a signed row member with 1–5 distinct methods in strictly ascending
order, each 1–16 uppercase ASCII letters. It is required for a `flow` holder
with an `agent_api_key` secret destination or with a specific `credential:`
subject. The vault checks that a specific credential is method-bound (a saved
API key or token key) before filing; Cingulate does not infer a key kind from
the credential ID. A flow row naming a `category:` subject is refused at
`rows[i].subject.id`. `methods` is forbidden on every other row, including a
flow's `site_login` or `local_program` secret row, and inside `destination.use`.
Missing or forbidden `methods` refuse at `rows[i].methods`; a malformed or
out-of-order entry refuses at `rows[i].methods[j]`.

### Credential destinations (0.55.0)

A `credential` subject on a row whose holder is `flow` is closed as `{kind:
"credential", id, destination}`, and `destination` is required. It says where
the automation may send the key, so the person approving sees it.

- `destination` has exactly the shape and checks of a secret subject's
  `agent_api_key` destination: `{kind: "agent_api_key", use}`, where `use` is
  `{host, path_prefix, location}` or `{rules: [{host, path_prefix}, …],
  location}`, with the same grammar, ordering and refusal paths, and since
  0.78.0 the same [ports and IP addresses](#ports-and-ip-addresses-0780). No other
  destination kind is accepted and `machine_id` is forbidden.
- `methods` stays a row member, required as before.
- The destination is not part of the row key, as for a secret. The signed
  payload binds it.
- A `category:` ID is still refused at `rows[i].subject.id`, before the
  destination is read.
- A credential held by an agent, project, package or computer keeps the plain
  `{kind, id}` subject in both versions; a `destination` there is refused at
  `rows[i].subject.destination`. Version 1 has no flow holder, so version 1
  rows never carry one.

| Condition | Field |
| --- | --- |
| Flow-held credential without `destination` | `rows[i].subject.destination` |
| A destination `kind` other than `agent_api_key` | `rows[i].subject.destination.kind` |
| An invalid `use` member or rule | the offending path under `rows[i].subject.destination.use` |

The card renders the destination as for a secret: `subject.destination`
repeats the signed object and `subject.destination_line` reads, for example,
`Sent only to api.appstoreconnect.apple.com/v1`. The subject keeps the
credential's served `name` and `name_source`, not `Secret ‹name›`.

### Card projection and compatibility

A flow `holder` adds `flow: {machine_id, computer, flow_id, install_id, version,
code_hash_short}` to `{id, name, name_source}`. `id` and `name` are `flow_id`,
and `name_source` is `"payload"`. `computer` has `name` and `name_source`, using
Connected Devices or `Unknown computer ‹short id›`. `code_hash_short` is the
first 12 hex digits. Display the automation, version and computer; distinguish
matching computer names using the short ID derived from `machine_id`.
Every short ID on the card, in `computers` and in flow and destination names,
uses one set: `payload.computers` plus every flow holder `machine_id` plus
every destination `machine_id`. A prefix starts at 8 hex digits and grows
until no other ID in that set shares it, so a machine shows the same short ID
everywhere on the card.

A secret `subject` uses `name: "Secret ‹name›"` with `name_source: "payload"`.
Its `destination` repeats the signed object and `destination_line` is a plain
sentence, for example `Sent only to api.github.com/repos`,
`Sent only to https://accounts.example.com`, or `Used by sudo on Study computer`.
When `destination` has a `machine_id`, the subject also has
`destination_computer: {name, name_source}`. It follows the same naming rules
as `flow.computer` and uses the same name as `destination_line`, even if the
machine is neither listed in `payload.computers` nor a flow holder. The member
is absent when the destination has no `machine_id`.
An agent-held secret renders the signed `workers` boolean on `holder` beside
`id`, `name` and `name_source`. Other rows omit it. Readers use the boolean to
distinguish the head alone from the head and its workers. The effective-grant
fact projection exposes the same coverage for guards.
`methods`, when present, is also rendered on the row, not inside `subject`.

An older decoder refuses the card at the first unrecognized member or kind. In
0.2.0 a flow API-key sample refuses at `rows[i].methods`, a flow site-login
sample at `rows[i].holder.kind`, and an agent-held secret sample at
`rows[i].holder.workers`; the minimal new-kind probes refuse at
`rows[i].holder.kind` and `rows[i].subject.kind`. See the
[payload vectors](../../test-vectors/grant-secrets-v1/) and
[served examples](../../test-vectors/grant-card-secrets-v1/).

## Alternative and batch grant cards (0.55.0)

These are card shapes, not new payload kinds. Each `{record_b64url,
payload_b64url}` entry is decoded against its own record exactly as on a
single-record card. On an operator read `grant.alternatives[i].card` and
`grant.records[i].card` are ordinary rendered grant cards; there is no
top-level `grant.card` for either shape. Each entry renders its own rows,
computers, expiry, and expert facts, in filing order.

For `keep_existing`, `cingulate-grant` 0.4.0 renders “Keep what your bots can do
today?” only when every row has `subject.kind: "bot"`. Otherwise it renders
“Keep these permissions?”. The outer batch title applies this rule to all rows
in the batch, while each entry applies it to its own rows.

An alternative contains only agent-held secret rows. All rows in an entry
name one head and use one `workers` value. Across alternatives all signed
facts match, except the grant ID (also reflected in the payload digest),
record times, payload expiry, and `rows[i].holder.workers` (also reflected in
the derived row key). IDs are distinct, and each duration/coverage combination
occurs at most once. `hour` means `expires_at_ms` is exactly 3,600,000 ms after
the record's `issued_at_ms`. `lasting` means `expires_at_ms` is null. A timed
alternative cannot include workers.

Since 0.92.0 a card can offer the hour without a record for it: `hour_grant` in
`cingulate-grant` 0.6.8 builds the record at the person's yes, from the lasting
alternative without workers. It takes the base record and payload, the new grant ID and
the time of the yes in milliseconds. In the payload only `grant_id` and `expires_at_ms`
change; in the record `id`, `issued_at_ms`, `deliver_until_ms` and `payload_digest`. Both
ends are exactly 3,600,000 ms after the yes.

Batch entries may use different holders and listed computers, but every
payload carries the same `decision` and a distinct grant ID. In aggregate,
`grant.records` may contain at most 64 rows, 64 distinct IDs in the signed
`computers` lists, and 262,144 decoded payload bytes. Existing groups and
secrets feature requirements apply across the whole card. See the
[filing contract](consent-requester-v2.md#alternative-and-batch-grant-cards-0550)
and [operator contract](consent-phone-v2.md#alternative-and-batch-grant-cards-0550).
