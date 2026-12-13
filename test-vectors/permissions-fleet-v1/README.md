# Permissions shared across computers (next)

These are real Cingulate `permissions.list_all` and `permissions.revoke` replies
served with a fixed clock, scratch store, and stand-ins for providers, Connected
Devices, and the revoke bus. The [`fleet-record-status-v1` fixture][fixture]
supplies the Connected Devices statuses. Mixed outcomes and final removal are
synthetic continuations. The statuses of a grant and its removal are separate.
The completed removal sample shows `revoke.complete: true`; the retention expiry
sample advances the clock past 24 hours and shows the row gone. Computer entries
that match the daemon's HELLO machine id carry `this_computer: true`.

Each sample gives the route, request parameters, and reply. Scoped revoke
samples also include the durable event where one was sent. Other computers'
outcomes appear on later list reads, not in the revoke reply.

Regenerate with `cargo run -p cingulate-vectors --example generate_vectors --locked`.
Add `-- --check` to compare the generated corpus without rewriting it.

[fixture]: ../../crates/ck-cingulate/tests/fixtures/fleet-record-status-v1/README.md
