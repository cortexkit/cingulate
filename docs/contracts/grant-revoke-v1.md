# grant-revoke/v1: durable revokes over the message bus

Status: agreed with the grant holders on 11 Dec 2026. Cingulate side implemented in ck-cingulate 0.43.0; each holder implements its reader and declares the capability when it ships.
Vectors: [`served-revoke-pending`](../../test-vectors/permissions-v1/served-revoke-pending.json),
[`served-list-all-revoke-pending`](../../test-vectors/permissions-v1/served-list-all-revoke-pending.json).

The key words MUST, MUST NOT and MAY are normative.

## Why

Standing grants stay with the module that enforces them (design ruling 12). Before this contract,
`permissions.revoke {module, id}` called that module once. If the module was down, the page got
`module_unreachable`, the revoke was lost, and the grant kept working when the module came back.
This contract makes a revoke durable: it waits on the message bus until the holder applies it.

## Roles

- **Cingulate** is the only publisher of revokes. It keeps a pending-revoke table and shows
  "Revoke pending" on the permissions page until the holder confirms.
- **A holder** is a module that provides `permissions/v1`. It reads its revokes with its own durable
  reader, applies each, and publishes a confirmation. A holder declares `grant-revoke/v1` in
  `capabilities.provides` when its reader ships. Cingulate uses the bus path only for holders that
  declare it; the others keep the direct-only path of `permissions/v1`.

## Subjects

| Event | Subject | Publisher | Reader |
|---|---|---|---|
| Revoke | `ck.{acct}.event.cingulate.grant_revoke.v1.{module}` | Cingulate | the holder's durable `m_{module}_revokes`, filter `event.cingulate.grant_revoke.v1.{module}` |
| Confirmation | `ck.{acct}.event.{module}.grant_revoke_applied.v1.cingulate` | the holder | Cingulate's durable `m_cingulate_revokes`, one literal filter per holder |

The bus provisions these durables from the event-consumer table in `cortexkit-bus-naming`
(0.5.18 or later). A holder's revoke reader is its own durable, separate from its other durables, and
runs for the module's whole life. Each module publishes only under its own `event.{module}.>`, so the
module token of a confirmation subject identifies its sender. Cingulate MUST drop a confirmation whose
subject module differs from the pending revoke's `module`.

## Revoke event

```json
{"revoke_id": "rvk_42_d823d2414c853b97", "module": "cerebellum", "grant_id": "grt_02",
 "granted_at_ms": 1000000, "requested_at_ms": 1500000}
```

| Field | Meaning |
|---|---|
| `revoke_id` | Opaque ASCII string of at most 64 bytes. Never reused for a different revoke, even after the Approvals store is restored from backup. A republish uses the original ID. Holders MUST NOT parse it. |
| `module` | The holder, the same id as the `permissions/v1` row's `module`. |
| `grant_id` | The `permissions/v1` row `id` the operator revoked. |
| `granted_at_ms?` | The row's `granted_at_ms` from Cingulate's last read of the holder, when it has one. Informational only. Absent when Cingulate has not read the row since it started, so a revoke to a holder that is down is never blocked on it. |
| `requested_at_ms` | Cingulate's clock when it accepted the revoke. **(0.87.0)** Never earlier than `granted_at_ms` in the same event: the person saw that permission, so the request is newer, even if the clock was ahead when it was given. A permission given again before such a request arrives is then removed as well, and the person is asked once more. |

### Apply rule

A holder MUST serialize applying a revoke with grant changes, as `permissions/v1` already requires.

| Holder state | Action | Outcome |
|---|---|---|
| No live row with `grant_id` | none | `not_found` |
| Live row with `granted_at_ms <= requested_at_ms` | revoke the row | `revoked` |
| Live row with `granted_at_ms > requested_at_ms` | keep the row | `kept_regranted` |

A holder MAY treat an expired grant that it still stores like a live row for this rule. It then
confirms `revoked` or `kept_regranted` instead of `not_found`; all three are confirmations.

Comparing with the time the operator revoked, not with the row's earlier time, keeps the
`permissions/v1` upgrade rule: a row upgraded in place before the revoke is still revoked, the
narrower outcome. A grant given again after the revoke is kept, so a late revoke can't remove it.

The time matters only if a later grant can have the same `grant_id`. If a holder's row `id` names one
grant and never another, for example because it is the `elicitation_id` of the card that created it,
the holder SHOULD remove the row whatever its time says and confirm `revoked`. The person saw exactly
this grant, and a clock that was ahead when it was given can't keep it. Card ids aren't given out
again, even after the Approvals store is restored from backup (0.76.0).

Both times come from the clock of the computer that holds the grant, because Cingulate and the holder
run on the same computer. A holder MUST NOT compare with a time from another computer.

A holder that copies its grant store from another computer, for example in an operator-run move, MUST treat each copied row's `granted_at_ms` as the earlier of its recorded value and the time of the copy on the new computer's clock. It may rewrite the rows once when it imports them, or apply the same rule when it compares. A copied row then always counts as older than any revoke pressed after the move, even if the old computer's clock ran ahead.

Applying the same `revoke_id` again after confirming it is harmless. A holder MAY apply the rule
again and confirm the current result, or repeat its first confirmation unchanged. The exception is
a stored `check_required`: a holder MUST NOT repeat it when the event now carries `check: "device"`;
it applies the rule again instead. A holder MUST ack the bus message only after its confirmation is
published. The one exception is a [removal on all computers](#fleet-removal-0450) that the holder
can't sign yet.

## Confirmation event

```json
{"revoke_id": "rvk_42_d823d2414c853b97", "grant_id": "grt_02", "outcome": "revoked", "applied_at_ms": 1500200}
```

`outcome` is `revoked`, `not_found` or `kept_regranted`. Cingulate treats any outcome, including one
it does not know, as a confirmation: it clears "Revoke pending". (0.55.0) A guard that keeps a denial
because the event doesn't carry `check: "device"` confirms `check_required`; see
["Verify it's you" for denials](#verify-its-you-for-denials-0550).

**(0.66.0)** If a holder answers `save_unconfirmed` to
[`permissions.revoke {id}`](permissions-v1.md#permissionsrevoke-id), it
waits for work already allowed by the grant to end before publishing its
confirmation. `save_unconfirmed` is a direct reply, not a confirmation outcome.

## Cingulate

`permissions.revoke {module, id}` for a holder that declares `grant-revoke/v1`:

1. Store a pending revoke. A second revoke of the same row while one is pending reuses it. If the
   store fails, refuse `permissions_unavailable`: nothing was accepted, so retrying is safe.
2. If the daemon reports the holder ready, call `permissions.revoke {id}` directly and answer as
   `permissions/v1` does, except that a failed, refused or lost call answers `pending`. If the holder
   is not ready, answer `pending` at once. **(0.76.0)** Before, a holder's Error frame answered
   `refused` with its code, although the stored revoke still reached the holder. Approvals now logs
   the code.
3. Publish it, also if the request ended early. Once stored, the revoke is accepted: a publish
   error, including a lost acknowledgement, leaves it for the outbox to retry with the same
   `revoke_id`. **(0.83.0)** Before, Approvals published first. A holder could then have removed the
   row before the direct call arrived, which answered `not_found`, so the person read
   `already_gone` and the holder's `message` was lost. Retries and replacement events
   wait for outstanding direct calls for the same module and provider row id, even if
   `revoke_id` changes. Once those calls finish, Approvals sends the pending replacement,
   not the old event. On restart there are no direct calls to wait for.

| outcome | When |
|---|---|
| `pending` | The revoke is stored and will reach the holder; the direct call did not settle it. |

Every other outcome keeps its `permissions/v1` meaning. A reader that does not know `pending` treats it
like `module_unreachable` and reloads the list.

**(0.71.0)** A durable holder's direct `permissions.revoke {id}` reply of
`revoked` may carry `message`, also with `stopping: true` (which Approvals
answers as `stopping`). It is served on the same terms as in
[permissions/v1](permissions-v1.md#permissionsrevoke-module-id): passed on
unchanged when valid in both the `{module, id}` and `targets` forms, dropped
with a warning while keeping the outcome when invalid, and ignored for
`not_found`. No client feature is needed. `message` travels only on this
direct reply: it is never stored on a pending revoke, never sent on a
`grant_revoke` event and never published on a `grant_revoke_applied`
confirmation.

**(0.67.0)** When a later request reused a revoke without a `fleet` payload, its confirmation covers
that request only if its outcome is neither `kept_regranted` nor `check_required` and its
`applied_at_ms` is equal to or later than the newest request time. An unknown outcome follows the
same timestamp rule. If the confirmation does not cover it, Cingulate records the confirmation and,
in the same transaction, queues a replacement with a new `revoke_id`, the newest request time as
its `requested_at_ms`, the same `check`, and no `granted_at_ms`. It publishes the replacement
promptly, and the row remains pending throughout. The reused revoke's original event is unchanged.
A grant made after the newest request is also newer than the replacement, so the holder keeps it.
Fleet revokes are excluded because their fleet grant id names one exact grant that is never reused.

Cingulate republishes every unconfirmed revoke once a day with the same `revoke_id`, so the event
stream's seven-day retention never drops one. It keeps confirmed revokes for 30 days.

`permissions.list_all` adds `revoke_pending: {requested_at_ms}` to each row with an unconfirmed
revoke. Surfaces show "Revoke pending" in place of the Revoke action. A reader that does not know the
member ignores it; a second revoke it sends is harmless. **(0.76.0)** A row whose `granted_at_ms` is
later than the newest request time doesn't carry it, except for a revoke with a `fleet` payload, which
names one exact grant: the permission was given again after the removal, so by the
[apply rule](#apply-rule) the holder keeps it, and it can be removed like any other.

## A computer without the message bus (0.70.0)

Approvals decides from one `catalog.list` reply. A `ckbus` entry counts as installed whether it is
ready, stopped or disabled, and keeps the behavior above. With no `ckbus` entry:

- `catalog_complete: true` proves there is no bus. Approvals stores and publishes nothing for a new
  removal. A holder that is not ready answers `module_unreachable` at once, before "Verify it's
  you". A ready holder gets the direct call, and a failed call or lost reply answers
  `module_unreachable`. `scope: "all_computers"` answers `scope_unsupported`. The only exception is
  a ready holder's valid direct `save_unconfirmed`: it still answers `pending` with its `message`,
  but no outbox row is stored and the next inventory read no longer lists the removed row.
- `catalog_complete: false` means another module may still enter the list. A removal involving a
  holder that declares `grant-revoke/v1` refuses the whole request with retryable
  `permissions_unavailable` before storing, publishing, calling or confirming. This includes a
  `targets` batch with only one such holder. Other holders keep their direct-only behavior.
- A missing `catalog_complete` member means an older service. The missing row proves nothing, so the
  established behavior above is unchanged. An unreadable catalog keeps `permissions_unavailable`.

An Approvals release that implements this section declares `grant-revoke-without-bus/v1` in
`capabilities.provides`. After a start, a holder may open its gated grants without the first drain
only when the same reply has `catalog_complete: true`, has no `ckbus`, and either has no `cingulate`
entry or that entry provides this capability. An unreadable or incomplete list, a missing
completeness member, a stopped or disabled `ckbus`, or a `cingulate` without the capability leaves
the grants gated; the holder reads again with backoff. It also reads the list again on every
`catalog.watch` change until it finds `ckbus`. When `ckbus` appears later, the holder starts its
reader as usual and need not gate its grants again.

A removal already pending when somebody uninstalled the bus stays pending and is not applied until
a bus is installed again or the person removes the permission once more.

Samples: [`permissions-no-bus-v1`](../../test-vectors/permissions-no-bus-v1/README.md).

### Removing a last-read permission (0.70.0)

If the holder cannot be read and durable delivery is available, Approvals uses
the row from its most recent full read in either `permissions.revoke` form,
regardless of the requesting reader's features. The request keeps its existing
confirmation and validation: in `targets`, the reviewed `grant_id` and any
`row_key` must still match, including for `scope: "all_computers"`. A mismatch
refuses with `row_changed`. An accepted removal is stored and answers `pending`.
If the holder stops between the two `targets` reads, the first successful full
read can supply the row for the second check.

A remembered allow uses the ordinary revoke confirmation. A “Don't allow” row
or a row with an unknown effect still needs “Verify it's you”. A holder never
changes an effect under the same id. If there is no remembered row, the single
`{module, id}` request still needs the device check and can queue the removal;
the `targets` form still answers `module_unreachable` if the row cannot be read
after the check.

**(0.71.0)** Remembered rows from an incomplete read (`incomplete` in
[permissions/v1](permissions-v1.md#incomplete-permissions-0710)) are offered
for removal by these same rules; marking a read or `last_read` as incomplete
changes neither removals nor their checks.

See the [last-read listing](permissions-v1.md#permissions-last-read-0700) and
[samples](../../test-vectors/permissions-last-read-v1/README.md).

## Fleet removal (0.45.0)

Starting with the next Cingulate release, the version 1 wire can describe a
fleet removal. Guards ship the updated reader before Cingulate sends them the
new form. The top-level `grant_id` remains the provider row id. An all-computers
revoke additionally carries:

```json
{"fleet":{"scope":"all_computers","grant_id":"<32 lowercase hex fleet grant id>",
          "row_key":"<grant-payload/v1 derived row key>"}}
```

A guard MUST match the fleet grant id and row key together when applying
the revoke. A replacement with the same provider row id is not a match.
The guard removes the reviewed local grant and submits the corresponding
unsigned `fleet-revoke/v1` to `callosum.fleet_revoke_sign`. It can do so for a
reviewed row already removed locally. Besides the reviewed grant, it removes only
earlier grants of the same row key, issued before `requested_at_ms` (0.78.0): the
person removed the row, and such a grant would bring it back. The removal record
then names every grant that was removed. Cingulate does not sign fleet records or
send the legacy direct revoke for this scope.

The guard's `grant_revoke_applied` confirmation may include
`"fleet_revoke":{"id":"<32 lowercase hex>","digest":"<64 lowercase hex>"}`.
Cingulate stores that reference and reads the removal record's status to learn
whether the other computers applied the removal. The confirmation alone does
not establish what happened on another computer. An identical delivery of
the revoke should confirm with the same removal reference, if one was issued.

**(0.65.0)** For an event with `fleet.scope: "all_computers"`, the guard may
confirm with `"fleet_error":{"code":"signer_refused"}`. The guard defines the
code; it must match `[a-z0-9_]{1,64}`, and Cingulate passes it through unchanged.
It means the local removal was applied (`outcome: "revoked"`, or `"not_found"`
when the row was already gone), no confirmed removal reference is available,
and the guard will not retry the submission. It is terminal. A lost signer reply
can lead to this confirmation if the guard can no longer prove whether a record
was issued. An ordinary lost reply that the guard can still retry does not use
`fleet_error`; the guard keeps retrying. It acknowledges the revoke only after
publishing the confirmation, as before.

**While the guard can't sign yet**, for example because its computer is signed out of the
person's account, it removes the permission on its own computer at once and does not
confirm. The row then says that the revoke is pending, which is true for the other
computers, and Approvals sends the revoke again every 24 hours with the same
`revoke_id`.

Only in this case the guard acknowledges the delivery without a confirmation.
Otherwise the bus would deliver it over and over and hold up the revokes behind it.
Before it acknowledges, it has durably removed the permission on its own computer and,
if it wants to confirm by itself later, stored the request with its `revoke_id`. A
repeated delivery then changes nothing. A guard that doesn't store the request signs
and confirms when the next repeat comes. A guard that gives up confirms with
`fleet_error`.

A guard that stores the finished removal record at once and hands it over later can
also confirm at once, with `fleet_revoke`. While Connected Devices doesn't know the
record, the row shows every computer as `unconfirmed`.

A guard that confirmed too early, with neither member, can confirm again with the
same `revoke_id` and `fleet_revoke`. Approvals takes the reference then, unless the
person has asked again meanwhile.

The guard MUST NOT send `fleet_error` together with `fleet_revoke`. If both are
present, Cingulate drops both members and keeps the plain confirmation. It drops
`fleet_error` if the code is malformed, if the event did not request
`all_computers`, or if `outcome` is anything other than `revoked` or `not_found`.
So a stored failure always means the guard's own computer no longer has the
reviewed grant. A stored removal reference always takes precedence, regardless
of which confirmation arrived first.

**(0.76.0)** A guard can also confirm with neither member that Approvals keeps, for
example `not_found` when it had nothing to sign. Then nobody knows whether the other
computers heard of the removal. The Permissions page says so with the failure code
`no_removal_record`, which is Approvals' own; a guard doesn't send it, but neither member. Unlike a guard's `fleet_error` it isn't
terminal: if the person asks again, Approvals queues a new revoke with a new
`revoke_id` for the same fleet grant, also while the guard still lists the row.
Before, it answered `pending` and sent nothing. A guard applies the new revoke like
any other.

**(0.87.0)** A guard that went back to an older version, one that doesn't advertise
`grant-revoke-fleet/v1`, can still find such an event in the stream. It doesn't know
`fleet`, finds nothing of its own and confirms `not_found`. Such a confirmation doesn't
settle the revoke: if it carries neither `fleet_revoke` nor `fleet_error`, and the guard
doesn't advertise the capability when Approvals reads it, the row stays pending. Approvals
sends the revoke again once the guard advertises the capability. Such an answer can also be
read after the guard's next update. So if a guard still lists the exact permission an hour
or more after Approvals sent the revoke, although it confirmed `revoked` or `not_found`
with neither member, the revoke is pending again and goes out once more. In both cases it
gets a new `revoke_id`, because a guard may repeat its first confirmation for one that it
knows.

**(0.87.0)** After a `fleet_error`, another request queues a new revoke only while the
guard lists the permission again, for example after a restore.

An old reader ignores the optional member and would perform only a local
revoke. Guards MUST advertise `grant-revoke-fleet/v1` alongside `grant-revoke/v1`
only after they understand the new fields and can request fleet signing.
Cingulate sends the fleet form only to such guards. Legacy messages and
confirmations do not change.

## Holder start rule

The [computer without the message bus](#a-computer-without-the-message-bus-0700) section
defines the only start exception and the catalog evidence a holder needs for it.

Every row in `permissions.list` is revoked over the bus, whatever made it. The start rule gates
fewer grants: the **gated grants** are the lasting allows created from a person's card answer, whatever
their scope or group. Not gated:

- module grants made by an operator command or a built-in default: a module can't answer a card, so
  gating them would stop unattended work;
- lasting denials, such as "Don't allow" and "don't ask again", which only narrow and stay enforced;
- one-time and in-call approvals, which are never listed.

On start, a holder reads its durable until nothing is waiting, and applies and confirms each revoke.
Until that first drain completes, it does not use its gated grants. A request that a gated grant would
cover MAY wait up to 2 seconds for the first drain. If the drain has not completed by then, the holder
asks with a card, exactly as if no grant existed. It never refuses for this reason, except as the next
paragraph says. So the bus is not a start dependency: the holder starts and serves at once, and a
healthy bus raises no burst of cards after a restart. While the bus is unreachable, the holder retries
with backoff and keeps serving with cards.

Some gated grants have no card to fall back on, because the caller runs unattended. Examples are an
automation's saved approval and a plugin enrolled from a person's card. These grants stay gated. A
request that only such a grant would cover waits the same 2 seconds. If the drain has not completed,
the holder answers with a retryable refusal that names this state, never a final one, and it neither
uses nor changes the grant. The holder defines the refusal code and records a sample of it. Callers
treat it as "try again later" and retry with bounded backoff. A holder declares `grant-revoke/v1` only
after its unattended callers handle that code.

A holder that can't tell whether an older grant came from a person's card treats it as gated. The
cost of that mistake is a short wait after a restart. The cost of the opposite mistake is using a grant
the person removed.

After the first drain, a later bus outage does not suspend gated grants. Revokes sent meanwhile wait in
the stream, Cingulate's direct call still reaches a running holder, and the page shows
"Revoke pending" until the holder confirms.

## Holders

Browser and Computer Use (`cerebellum`), AFT (`aft`), Service Connections (`plexus`), Model Runner
(`broca`), Fonsos and Projects (`entorhinal`), Credential Vault (`claustrum`). A new holder needs a row in the event-consumer table
for its reader and a literal filter on `m_cingulate_revokes` before it declares `grant-revoke/v1`.

<a id="device-check-for-denials-0550"></a>

## "Verify it's you" for denials (0.55.0)

Removing a standing
denial (`effect: "deny"`) can widen access, so Approvals asks the person to "Verify it's you" before it
accepts the revoke of a denial, of a row with an `effect` it doesn't know, or of a row it couldn't
read ([permissions/v1](permissions-v1.md#removing-a-denial-needs-verify-its-you-0550)). Approvals
declares `deny-revoke-check/v1` in `capabilities.provides` when it sends the member below.

```json
{"revoke_id": "rvk_43_5fe454b7f0931cc0", "module": "plexus", "grant_id": "plxr_07",
 "granted_at_ms": 1000000, "requested_at_ms": 1500000, "check": "device"}
```

| Field | Meaning |
|---|---|
| `check?` | `"device"` when the person passed "Verify it's you" before Cingulate accepted this revoke. Absent for the revoke of an allow, which keeps its single silent confirmation. |

- The member is stored with the pending revoke, so every republish of the same `revoke_id` carries
  it. If a revoke of the same row was already pending without it, a checked request adds it and
  Cingulate sends the event again under the same `revoke_id`. A check is never removed.
- A removal on all computers is published only after the check. The `check` member is on this event
  only; the signed fleet records are unchanged. If the row's removal on all computers is still kept
  under an earlier revoke without the check, a removal that passes the check either adds the check
  to that revoke, while it is unconfirmed, and sends it again, or, when the guard confirmed it
  `check_required`, queues a new checked revoke for the row. A removal that has its removal record is
  not sent again.

Guards:

- A guard removes a denial from an event only when the event carries `check: "device"`. An event
  without it, queued by an older Approvals or published before the release reached every computer,
  leaves the denial in place, and the guard confirms it with outcome `check_required`. Cingulate
  treats that, like any outcome, as a confirmation and clears "Revoke pending", so the row stays
  listed under the same `id` and the person can remove it again.
- Guards rely on the member only after the checking Approvals build runs on every computer.
- Rows without `effect` are applied exactly as before, with or without the member.

| Holder state | Action | Outcome |
|---|---|---|
| Live denial with `grant_id`, event without `check: "device"` | keep the row | `check_required` |

The other rows of the [apply rule](#apply-rule) are unchanged.

Readers: apps clear their own pending state from a fresh read of the row, never from a version
change, and read once without `since_version` after a revoke reply. The listing `version` hashes the
listing's content, so after a guard confirms `check_required` it differs from the inventory that
showed `revoke_pending` but can equal the inventory from before the request. Samples record the
inventory before and after: the same denial `id`, with `revoke_pending` cleared
([`permissions-deny-revoke-v1`](../../test-vectors/permissions-deny-revoke-v1/README.md)).
