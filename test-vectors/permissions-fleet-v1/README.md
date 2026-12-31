# Permissions shared across computers (next)

These are real Cingulate `permissions.list_all` and `permissions.revoke` replies
served with a fixed clock, scratch store, and stand-ins for providers, Connected
Devices, and the revoke bus. The [`fleet-record-status-v1` fixture][fixture]
supplies the Connected Devices statuses. Mixed outcomes and final removal are
synthetic continuations. The statuses of a grant and its removal are separate.
The completed removal sample shows `revoke.complete: true`; the retention expiry
sample advances the clock past 24 hours and shows the row gone. Computer entries
that match the daemon's HELLO machine id carry `this_computer: true`.
Shared rows carry `fleet.revoke_all: true` when the guard provides both
`grant-revoke-fleet/v1` and `grant-revoke/v1` and the message bus is not proven
absent, except on a kept row whose removal on all computers was already asked for.

The [local published answer](served-list-local-published.json) and its
[higher-revision replacement](served-list-local-revision-replaced.json) use
the [`fleet-record-status-v1.1` fixture][fixture-v1.1].

[`served-list-approved-grant-card`](served-list-approved-grant-card.json) joins
the grant in the [grant-card approval sample](../grant-card-v1/cases.json)
with applied states for its computers. The provider row and joined reply
use the same grant id, record digest, row key and computer ids as the approval.

The confirmation samples record a declined revoke in both the
[single-target](served-revoke-single-target-confirmation-declined.json) and
[`targets`](served-revoke-targets-confirmation-declined.json) forms. The
[confirmed single-target request](served-revoke-legacy-single-target.json)
removes the same provider row.

Each sample gives the route, request parameters, and reply. Scoped revoke
samples also include the durable event where one was sent. Other computers'
outcomes appear on later list reads, not in the revoke reply.

## Changes since the `permissions-fleet-v1.2` tag

`permissions-fleet-v1.3` records newly minted revoke IDs in
`served-revoke-this-computer.json` and `served-revoke-all-computers.json` with
seeded suffixes in the production shape.

## Changes since the permissions-fleet-v1.3 tag

To be tagged `permissions-fleet-v1.4`. New `served-list-kept-*` samples show
what local Desktop, paired Desktop, and paired phone routes read from Cedar.
Each sample includes the durable event and the guard confirmations in arrival
order. In the pending samples the guard hasn't confirmed yet. The failure
samples cover `revoked`, `not_found`, and mixed grant states in `fleet.computers`
while `revoke.computers` stays `unconfirmed`. The malformed confirmation leaves
no record, so since 0.76.0 it shows `failed` with Approvals' own code
`no_removal_record`. The completed and precedence samples show
`record` and `complete` without `failed`, including both arrival orders.

## Added in ck-cingulate 0.100.0

[`served-list-computer-gone`](served-list-computer-gone.json): a computer left the account
while a permission was shared with it. Connected Devices doesn't name it any more, and its
row keeps the last name with `name_source: "last_known"`.

Regenerate with `cargo run -p cingulate-vectors --example generate_vectors --locked`.
Add `-- --check` to compare the generated corpus without rewriting it.

[fixture]: ../../crates/ck-cingulate/tests/fixtures/fleet-record-status-v1/README.md
[fixture-v1.1]: ../../crates/ck-cingulate/tests/fixtures/fleet-record-status-v1.1/README.md
