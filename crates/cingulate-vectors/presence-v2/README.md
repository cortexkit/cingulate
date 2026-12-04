# Presence samples, v2

These samples use Cingulate's presence handlers, its streaming sink, and the
shared presence routing function. Times are receiver-stamped Unix epoch
milliseconds. The daemon-trusted desktop and stamped phone merge in
`get-merged.json`. `refuse-report-cktui.json` shows that an unstamped terminal
cannot report presence, even when it sends `app: cktui` in the body.
`watch-sequence.json` contains opening, coalesced change and expiry frames.
`route.json` shows when to skip a notification already visible in the app,
when old reports no longer suppress a notification, and how to choose between
phone and desktop delivery.

This corpus supersedes `presence-v1`, whose bytes remain unchanged. The version
names the samples, not a change to the presence wire methods. All inputs are
invented test data and name no real person, device or deployment.

Generate or check from the repository root:

```sh
cargo run -p cingulate-vectors --example generate_presence_vectors --locked
cargo run -p cingulate-vectors --example generate_presence_vectors --locked -- --check
```

`SHA256SUMS` covers every file except itself. Consumers should pin its digest
with the release's git tag.
