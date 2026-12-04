# Desktop trust required, v1

These are refusals from the real Cingulate handlers on a plain `Direct` route
without an `operator_app` stamp. The requests use invented data and run against
a scratch store with a pending card. An unstamped caller cannot list pending
cards, start a pending-card watch, or answer the card, even one it filed itself.
A stamped phone or daemon-trusted Alfonso desktop app is required for operator
operations; requester operations are separate.

Each `*-request.json` is the request envelope. Each `*-refusal.json` is a
transport refusal rendered as `{"code","message"}`, without a result wrapper
or trailing newline. The watch refusal comes before any stream item.

Check every byte (including `SHA256SUMS`, which covers every other file):

```sh
cargo test -p cingulate-vectors --locked --test desktop_trust_required
```

To regenerate, prefix that command with `CK_EMIT_DESKTOP_TRUST_REQUIRED_VECTORS=1`.
