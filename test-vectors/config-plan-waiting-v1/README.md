# Settings cards that wait

The files come from the real Cingulate handler with a scratch store and a fixed
clock. `signature_b64url` is a placeholder, not a valid signature.

## `waiting-card.json`: a card without a deadline

It follows one `config_plan` card that was filed without
`expires_in_ms`. Three days pass between the filing and everything after it.

| Member | What it shows |
| --- | --- |
| `filing` | `reserved:callosum` files the plan. `config-plan-no-expiry/v1` in Approvals' `capabilities.provides` says that it may leave the deadline out. |
| `repeat` | The same filing three days later returns the same card. |
| `operator_reads` | `consent.list_pending`, `consent.get` and `consent.watch_pending` on the phone, a paired Desktop and the local Desktop. The card has no `expiresAtMs`. |
| `answer` | An approval from the phone. |
| `requester_read` | The requester reads the statement and signature. They stay readable for 24 hours after the answer. |
| `report` | The requester couldn't verify the answer, so the card is open again with `round: 1`, still without a deadline. |
| `operator_reads_asked_again` | The same nine reads of the card that asks again, with `unverified`. |

## `replaced-card.json`: a card that gives way to a new one, twice

Another setting is changed before the person answers, and then one more. Each time
the requester files the new plan under the same `dedup_key`.

| Member | What it shows |
| --- | --- |
| `filings` | Three filings and the id that each one got. |
| `open_page` | What a phone's `consent.watch_pending` sends meanwhile. Each time the old card comes as `withdrawn`, and then the new one with `replaces`: newest first, so the third card names the second and the first. |
| `list_now` | `consent.list_pending` afterwards: only the third card, with the same `replaces`. |
| `first_card_now` | A page that still shows the first card reads it: `withdrawn`. |

## `found-by-key.json`: a requester that never read the card's id

It stopped after its filing and before the reply. `consent.get` takes the
`dedup_key` in place of the id (`consent-get-by-key/v1`).

| Member | What it shows |
| --- | --- |
| `before_the_filing` | The filing never arrived: `elicitation_not_found`. |
| `open` | The card still waits. The requester can go on waiting for it or withdraw it. |
| `answered` | The person answered in the meantime: the statement and signature are there. |

Generate with `cargo run -p cingulate-vectors --example generate_config_plan_waiting_vectors`.
Pass `-- --check` to compare the generated files and `SHA256SUMS`, or
`-- --output DIRECTORY` to write elsewhere.
