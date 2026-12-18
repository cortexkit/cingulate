# cingulate-grant

Canonical grant payloads and deterministic card rendering. The crate decodes
[`grant-payload/v1`](../../docs/contracts/grant-payload-v1.md) and
[`grant-payload/v2`](../../docs/contracts/grant-payload-v2.md) against the facts
of a carrying fleet grant record. It does not verify signatures or enforce
permissions.

Starting with 0.4.0, a `keep_existing` card is titled “Keep what your bots can
do today?” only when every row has `subject.kind: "bot"`; otherwise it is
“Keep these permissions?”. This changes the rendered card, not the signed
payload format. See the [changelog](CHANGELOG.md) for other version changes.
