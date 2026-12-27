# deny-payload/v1: what a person doesn't allow

Vectors: [`deny-payload-v1`](../../test-vectors/deny-payload-v1/). The key words
MUST, MUST NOT and MAY are normative. Decoder, encoder, card and `covers` are in
`cingulate-grant` since 0.6.0.

A person can answer a request with "Don't allow", and that answer can count on all of
the person's computers. This payload says what is refused. It is carried by a signed
`fleet-deny/v1` record, as a [permission's payload](grant-payload-v1.md) is carried by
a `fleet-grant/v1` record. The decoder checks the payload against the record, not the
record's signature.

A refusal is only ever a "no". The payload has no member that allows, replaces, ends
or decides anything.

## Payload

```json
{
  "kind": "deny-payload/v1",
  "deny_id": "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0",
  "issuer": "example-guard",
  "computers": "fleet",
  "rows": [
    {
      "holder": {"kind": "every_agent"},
      "subject": {"kind": "connection", "id": "mail-1"},
      "resource": {"kind": "email", "key": "exact:press@example.com", "label": "press@example.com"},
      "actions": [{"id": "mail.send", "label": "Send email"}]
    }
  ]
}
```

| Member | Required value |
| --- | --- |
| `kind` | `deny-payload/v1`. |
| `deny_id` | Exactly 32 lowercase hexadecimal digits, equal to the record's `id`. |
| `issuer` | Guard module ID matching `[a-z][a-z0-9-]{0,63}`, equal to the record's `issuer`. |
| `computers` | Equal to the record's `computers`: the string `"fleet"` for every computer of the person, also later ones, or 1–64 distinct, sorted machine IDs. |
| `rows` | 1–64 rows, sorted by derived row key, distinct by that key. |

Each row contains `holder` and `subject`, and MAY contain `resource` and `actions`.
An absent member means everything. JSON `null` and an empty list are refused, so that
neither is taken for "everything".

| Member | Required value |
| --- | --- |
| `holder` | `{kind: "agent", agent_id}`: the agent and its workers. `{kind: "project", project_root}`: every agent and worker in the project; `project_root` follows the [project folder rule](grant-payload-v1.md#project-folders) (Windows folders since `cingulate-grant` 0.6.1). `{kind: "every_agent"}`: every agent and its workers, also those that don't exist yet. A permission can't have this last one. |
| `subject` | `{kind, id}` as in a permission. The kind `secret` is accepted too, with its name as `id` and without `destination`: the refusal has to go on counting when the destination changes. |
| `resource` | `{kind, key, label}` as in a permission. Absent: everything of the subject. Forbidden for a secret. |
| `actions` | 1–32 `{id, label}` entries, sorted by `id` and distinct by it. Absent: every action. There is no definition digest: the refusal has to go on counting when the action's definition changes. |

Every other member is refused as unknown, at its own path. That includes the members
of a permission `decision`, `replaces`, `expires_at_ms`, `effect`,
`definition_digest`, `groups`, `methods` and `workers`.

Canonical bytes, the limit of 65,536 bytes, the form of IDs, keys and labels, and the
paths of refused fields are those of [grant-payload/v1](grant-payload-v1.md). The
decoder stops at the first failure:

| Code | Field | Condition |
| --- | --- | --- |
| `payload_too_large` | `$` | Byte limit exceeded. |
| `invalid_json` | `$` | JSON or UTF-8 cannot be decoded. |
| `payload_not_canonical` | `$` | Re-serialization does not reproduce the input. |
| `payload_digest_mismatch` | `payload_digest` | Digest differs from the carrying record. |
| `deny_id_mismatch` | `deny_id` | ID differs from the carrying record. |
| `issuer_mismatch` | `issuer` | Issuer differs from the carrying record. |
| `computers_mismatch` | `computers` | Computers differ from the carrying record. |
| `invalid_field` | offending path | Unknown, missing or invalid field or array entry. |

A decoder of permissions refuses this payload, and this decoder refuses a permission.

### Row key

The row key has the form `<holder>|<subject.kind>:<id>|<resource>` with the same
escapes as [in a permission](grant-payload-v1.md#row-key). The holder
`{kind: "every_agent"}` gives `every_agent`:

```text
every_agent|connection:mail-1|email:exact:press@example.com
```

`valid_row_key` checks the row keys of permissions, so it refuses this holder.

## Does a refusal cover a request?

`covers(deny, request)` answers `yes`, `no` or `cannot_tell`. **A guard MUST treat
`cannot_tell` like `yes`: it refuses the request.** Only `no` leaves the decision to
the permissions.

A guard asks this for every refusal that counts on its computer, before it applies any
permission. The function doesn't look at `computers`.

The request is `{agent_id, project_root?, subject: {kind, id}, resource?: {kind, key},
action_id}` for one target. A guard with several targets, such as an email to three
people, asks once for each. One `yes` or `cannot_tell` refuses the whole request.

**The refusal is compared with the request, never with a permission.** After "Always
allow example.com" and a "no" for mail.example.com, www.example.com stays allowed.

A row covers the request if all four parts match. If one part is a certain `no`, the
row's answer is `no`. Otherwise, if one part can't be settled, it is `cannot_tell`.
Among several rows, `yes` counts more than `cannot_tell`, and that more than `no`.

Since `cingulate-grant` 0.6.1 a project folder on Windows is compared as Windows
compares folders: `C:\Src\App` and `c:\src\app` are one place, while `/Src/App` and
`/src/app` are two. A folder in the request that can't be read gives `cannot_tell`,
never `no`. Samples: [`grant-project-folders-v1`](../../test-vectors/grant-project-folders-v1/).

| Part | Match |
| --- | --- |
| Holder | `every_agent` matches always. An agent matches by its ID; for a worker, the request names the agent it works for. A project matches by its folder: for a folder with `/`, byte for byte; for two Windows folders, since `cingulate-grant` 0.6.1, ignoring case, also in a small drive letter of the request (`C:\Src\App` covers `c:\src\app`, never `c:\src\app\sub`). A request without `project_root`, or whose `project_root` is not one plain absolute folder (such as `C:/demo` or `C:\a\..\b`), gives `cannot_tell` for a project. |
| Subject | The same kind and ID. |
| Action | Its ID is listed, or the row has no `actions`. (0.6.6) For a secret, `use` also covers `sign_in`: signing in with a saved login uses it. |
| Resource | See below. |

| Resource in the row | Resource in the request | Answer |
| --- | --- | --- |
| absent | anything, or absent | `yes` |
| present | absent | `cannot_tell` |
| one kind | another kind | `cannot_tell` |
| `email` or `website` | the same kind | See the next two sections. |
| any other kind | the same key | `yes` |
| `repository` or `account` | another key that a permission could have | `no` |
| `repository` or `account` | a key that a permission couldn't have, such as `github:Example-Org/Demo` | `cannot_tell` |
| `mail_domain`, `host`, `folder`, `target` | another key | `cannot_tell` |

### Emails

The request names one address: `exact:‹address›`. Upper case in it is fine. A key that
names more than one address, or that isn't a valid key once its domain is in lower
case, gives `cannot_tell`, also against `anyone`.

There is one exception (`cingulate-grant` 0.6.2). A permission can't name an address with
letters outside ASCII before the `@`, such as `jörg@example.org`, but its domain is
certain. So `anyone` and `domain:` answer it like any other address, and a refused
address at another domain answers `no`. At the same domain the answer is
`cannot_tell`, because a mail server may read such a letter like a plain one.

- `anyone` covers every address.
- `domain:` covers the addresses of the domain and of everything below it. These are
  one domain each: gmail.com and googlemail.com; since `cingulate-grant` 0.6.1 also
  icloud.com, me.com and mac.com, and proton.me, protonmail.com and pm.me; since 0.6.4
  also protonmail.ch, and ya.ru with all domains of Yandex, such as yandex.com and
  yandex.com.tr.
- `exact:` covers what may be the same mailbox, at any of these domains. Case doesn't
  matter, and of the part before the `@` only what stands before its first `+` counts.
  At Gmail the dots in it don't count either, and at Proton neither dots, hyphens nor
  underscores. At Yandex a dot and a hyphen are the same.

Only a refusal is read this widely. A permission for an address counts for exactly
that address.

| Refused | Asked for | Covered |
| --- | --- | --- |
| boss@example.org | BOSS@Example.ORG | yes |
| boss@example.org | boss+x@example.org | yes |
| boss+first@example.org | boss@example.org | yes |
| boss@example.org | b.oss@example.org | no |
| boss@example.org | boss+x@mail.example.org | no |
| b.oss@gmail.com | boss+x@googlemail.com | yes |
| boss@icloud.com | boss@me.com | yes |
| b.oss@icloud.com | boss@me.com | no |
| bo.ss@proton.me | b-o_ss@protonmail.com | yes |
| the.boss@yandex.ru | the-boss@ya.ru | yes |

### Websites

The request names one site: `site:‹origin›`. Its host is compared in lower case and
without one dot at its end. The scheme, `http` or `https`, and the port don't matter;
the scheme's own port may be written out.

| Host in the request | against `site:` | against `domain:` | against `public` |
| --- | --- | --- | --- |
| a domain | `yes` for the same host, otherwise `no` | `yes` for the domain and everything below it, otherwise `no` | `yes` |
| `localhost`, a name below it, or a loopback address (`127.0.0.1`, `[::1]`) | `no` | `no` | `no` |
| another IP address, or a name without a dot such as `router` | `no` | `no` | `cannot_tell` |

Everything else gives `cannot_tell`: a key that doesn't start with `site:`, a path, a
user name, a backslash, a space, letters outside ASCII, and other ways to write a
number, such as `127.1` or `0x7f.1` for 127.0.0.1.

So the guard needs to repair nothing. If it opens an address that a browser has
already read, it takes the origin from there.

## Card

`render_deny(payload, names)` gives:

| Member | Value |
| --- | --- |
| `rows` | In payload order: `{holder, subject, resource, actions, row_key, line}`. `holder` and `subject` have `{id, name, name_source}` as on the [card of a permission](grant-payload-v1.md#rendering). `every_agent` is `{id: "every_agent", name: "Every Fonso", name_source: "fixed"}`. `resource` is `{key, label}` or `null`. `actions` lists the labels, or is `null` for every action. |
| `computers` | `"fleet"`, or the listed computers as on the card of a permission. |

`line` is the whole row in one sentence. To people, an agent is called a Fonso:

- "No Fonso may send email with Gmail to press@example.com."
- "Cedar may not send email with Gmail to anyone at example.com."
- "No Fonso in Garden may close issues with Example bot on example-org/demo."
- "Cedar may not browse on www.example.com."
- "Cedar may not use Example Notes."
- "Cedar may not email anyone at example.com with Gmail."
- "No Fonso may open example.com and everything below it."

It has the parts of a [permission's sentence](grant-payload-v1.md#one-sentence-for-each-row),
with these differences:

- The labels are joined with commas and "or".
- Without `actions` the verb is "use ‹subject›", then "on" and the resource. For an
  email it is "email ‹address› with ‹subject›", and for a website "open ‹website›",
  with "with ‹subject›" unless that is the ability `browser`.
- A site is named by its host, because the refusal counts for every scheme and port,
  and `public` is "any public website". The labels "www.example.com only" and "all
  public websites" could be read as if other websites were the refused ones.

A sentence has at most 400 characters and is shortened like a permission's: "No Fonso
may read email, search email or 6 others with Gmail."

### Words for translation

In `cingulate-grant` 0.6.7 and later, `deny_words(payload, names)` returns one
optional phrase for each row in `render_deny(payload, names)`, in the same order.
The phrases have module `cingulate-grant`; the crate ships its phrase list as
`causes-cingulate-grant.json` and exposes those bytes as `CAUSES_JSON`. The
[recorded samples](../../test-vectors/deny-words-v1) show the values and the English
they describe. This adds nothing to the signed payload or the card.

Keep `line` as the English fallback. Use it when the reader cannot translate the
phrase or `deny_words` gives `None`: a shortened sentence, a row that names more
than one action, or a name that is empty, longer than 400 characters or has a
control character or one that turns the direction of text.
