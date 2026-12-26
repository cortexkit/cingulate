# Spending cards for a step or a whole run

What a phone gets for three cards of the Spending Tracker (`reserved:astrocyte`), and what the
Tracker reads after the answer. A card can allow one expensive step (`allow_once`), or the
steps of one run up to the extra amount that the card names (`allow_run`). Both need
"Verify it's you".

| Card | Its title | The recorded answer | In the history |
|---|---|---|---|
| `once` | Allow $5.80 extra for this step? | `allow_once` | Allowed once |
| `over` | Allow up to $1.00 extra for this run? | `allow_run` | Allowed for this run (0.88.0) |
| `remaining` | Allow up to $5.00 extra for this run? | `deny` | Not allowed |

- `filing-<card>.json`: the `consent.request` call as the Spending Tracker sends it.
- `<card>-phone-get-reply.json`: the card as a paired phone reads it, with exactly the title,
  question, facts, buttons and `scope` of the filing. `phone-list-*` has all three.
- `<card>-phone-answer-without-check-*`: a yes without the check is refused, and the card stays
  open. `<card>-phone-answer-*` is the recorded answer.
- `<card>-requester-get-reply.json`: `answered_choice_id` is the id of the chosen option.
- `phone-history-*`: the three answers in the history.

All three cards lie in one scratch store, so their ids differ. Every `-reply.json` has the exact
bytes from the real handler. All amounts, names and ids are invented.

To regenerate everything but the filings and this file, run:

```sh
cargo run -p cingulate-vectors --example generate_consent_requester_astrocyte_run_vectors --locked
```

Append `-- --check` to compare without writing.
