# An hour that counts from the yes (0.87.0)

Cards for a saved secret on a computer that shares permissions, with "For an hour" as a
choice for this computer. The hour starts with the person's yes. Approvals declares
`secret-hour/v1` in `capabilities.provides`, and an app declares the feature
`secret-hour`. The rules are in
[An hour from the yes](../../docs/contracts/consent-phone-v2.md#an-hour-from-the-yes-0870).

| File | What it shows |
|---|---|
| `main-agent-card.json` | The card of a main agent: "Once", "For an hour", "For a day" and the lasting permission, once for it alone and once with its workers. The person presses "For an hour". |
| `worker-card.json` | The card of a worker. It has only the statement, and the app offers its `durations`. |
| `waiting-login-card.json` (0.91.0) | The card of a main agent for a saved login that also covers pressing the sign-in button. It stays open for a day, and the person presses "For an hour" after 23 hours. |
| `refusal.json` | A filing with this choice and with a prepared permission for an hour. A card never shows both. |

The cards are recorded on each route: `paired-phone`, `paired-desktop` and
`local-desktop`, the app on the vault's own computer. Each has the filing (`file`), what
the app gets (`get`), the refusal for an app that doesn't declare the feature
(`app_without_the_feature`), the `answer`, and what the vault then reads
(`requester_get`). A paired device signs the envelope with `duration: "hour"` and
`grant_expires_at_ms` = `issued_at_ms` + 3,600,000. The local app sends only the choice.

**A card can wait for a day.** No capability is needed for that. It ends with the earliest of
the statement's `request_expires_at_ms`, the records' `deliver_until_ms` and `expires_in_ms`.
Give the records a later `deliver_until_ms` than the card's end, at most 7 days after
`issued_at_ms`: after a yes in the last minute, the lasting permission still has to reach
the other computers.

All ids and keys are invented. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_secret_hour_vectors --locked
```

Append `-- --check` to compare without writing.
