# The facts of a card's texts

[`cards.json`](cards.json) records filings and replies from Approvals. The cards
cover a spending limit, a mail plugin, calendar picks, an automation update,
a password field and a command that the filer could not read in full. An app
that can't sign sees the mail choice for this computer. An app that can't run
the check on the send choice doesn't get that choice. The command keeps its
English note, which Approvals writes. The module's own read of the calendar
card (`picks-requester-get`) has no `words`.

The spending request is filed again with another phrase for the same title; it
gets a new id. Five filings show what is refused: too few facts, one too many,
an unknown join, a thing without a name and `words` on a command outside the sandbox.

See the [requester](../../docs/contracts/consent-requester-v2.md#the-facts-of-a-cards-texts-0890)
and [app](../../docs/contracts/consent-phone-v2.md#the-facts-of-a-cards-texts-0890) contracts.

```sh
cargo run -p cingulate-vectors --example generate_card_words_vectors --locked
cargo run -p cingulate-vectors --example generate_card_words_vectors --locked -- --check
```
