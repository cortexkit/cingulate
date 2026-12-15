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
keys, names and rendering levels.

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
