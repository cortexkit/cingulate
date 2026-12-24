# Everyday cards and the setting "Verify it's you for approvals" (0.77.0)

Recorded from the real consent handler. A module marks a card with
`everyday: true`, and the person's setting `card_check` decides whether allowing
it needs "Verify it's you" (`tap_and_check`) or only a tap (`tap`). The
[filing](../../docs/contracts/consent-requester-v2.md#everyday-cards-0770) and
[reading](../../docs/contracts/consent-phone-v2.md#everyday-cards-0770) rules are
in the contracts.

- `schema.json` is what Approvals declares to the CortexKit service: the setting
  with its texts, its default and its four safety levels.
- `phone.json`, `paired-desktop.json` and `local-desktop.json` each record two
  everyday cards on that device, under both values: `website` (a site) and
  `sandbox` (a command outside the sandbox). `setting` is the value that the
  service delivered. `answer_without_check_refused` is the answer without a passed
  check: the phone sends no `userPresence`, and on a Desktop the first check is
  declined. `operator_confirms` holds the texts of the checks that Approvals asked
  the service for. A paired Desktop checks for a command under both values, as it
  did before; only under `tap_and_check` the answer records `presence`.
  `requester_get` is what the module reads back, with `everyday` as filed.
- `switch-while-open.json` is one card while the setting changes three times. Each
  change brings a watch item and moves the list's `revision` on. The app then
  answers as if a tap were still enough and is refused, the card stays open, and
  the answer with a passed check counts.
- `with-require-presence.json` has the same card with `require_presence: true`
  beside `everyday: true`. It needs the check under both values.
- `filing-refusals.json` records `everyday` with a value that isn't a boolean.
- `query.json` records `consent.card_check`: before Approvals could read its
  settings, under both values, and from callers that may not ask.

All names, addresses and ids are invented. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_card_check_setting_vectors --locked
```

Append `-- --check` to compare without writing.
