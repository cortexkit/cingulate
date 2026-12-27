# An hour that counts from the yes, on a worker's card (0.87.0)

The card for a saved secret that a worker asked for, on a computer that shares
permissions. The vault's statement offers `hour` among its `durations`, and the hour
starts with the person's yes. Approvals declares `secret-hour/v1` in
`capabilities.provides`, and an app declares the feature `secret-hour`. The rules are in
[An hour from the yes](../../docs/contracts/consent-phone-v2.md#an-hour-from-the-yes-0870).

A main agent's card has a permission of its own for this since 0.92.0, see
[grant-hour-v1](../grant-hour-v1/README.md). Until 0.91.0 this set also had such a card,
with `hour` in `local_choices`; no vault has ever sent one.

`worker-card.json` has the card on each route: `paired-phone`, `paired-desktop` and
`local-desktop`, the app on the vault's own computer. Each has the filing (`file`), what
the app gets (`get`), the refusal for an app that doesn't declare the feature
(`app_without_the_feature`), the `answer`, and what the vault then reads
(`requester_get`). A paired device signs the envelope with `duration: "hour"` and
`grant_expires_at_ms` = `issued_at_ms` + 3,600,000. The local app sends only the choice.

All ids and keys are invented. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_secret_hour_vectors --locked
```

Append `-- --check` to compare without writing.
