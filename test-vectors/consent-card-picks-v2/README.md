# Consent card picks with item nouns

These are real handler replies for a generic `consent` card asking which
calendars and chats Garden Planner may use. All names, ids and labels are
invented. See the [requester](../../docs/contracts/consent-requester-v2.md#card-picks-and-the-persons-check-0340)
and [phone](../../docs/contracts/consent-phone-v2.md#card-picks-and-the-persons-check-0340)
contracts for the rules.

`cases.json` repeats the scenarios from [v1](../consent-card-picks-v1) with
`"item_noun": "calendar"` on the calendar section. Requester records return
`item_noun` and phone and desktop records return `itemNoun`. The chat section
omits it, so apps fall back to the section label there. The digest and answer
examples are unchanged by the display field. The capability is still named
`consent-card-picks/v1`. Both versions show “Fonsos and Projects” as the requester
name.

Regenerate or compare both corpora from a checkout:

```sh
cargo run -p cingulate-vectors --example generate_consent_card_picks_vectors --locked
cargo run -p cingulate-vectors --example generate_consent_card_picks_vectors --locked -- --check
cargo test -p cingulate-vectors --test consent_card_picks --locked
```
