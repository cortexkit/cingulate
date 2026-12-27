# Cards for automations, as an app gets them

[`cards.json`](cards.json) has the questions that the module for automations asks today: an
automation that is new or came to this computer with a move, for one Fonso, a workspace or
everybody; one that the person removed before (`install-removed`), or one like it (`resume-…`);
a run whose outcome isn't known; and an automation that stopped itself. `moved` is as an
older version filed it.

For each case:

- `filing` is the request as the module sends it.
- `phone` is the reply to `consent.get` for a paired phone, `desktop` the one for the app on
  this computer. Neither sends `clientFeatures`.

Show titles, labels, facts and warnings as they come and decide by an option's `id` and
`effect`. A card of an older version, such as `moved`, says "flow" where the others say
"automation", and both can be open at the same time. All names, ids and paths are invented.

See the [app contract](../../docs/contracts/consent-phone-v2.md).

```sh
cargo run -p cingulate-vectors --example generate_automation_cards_vectors --locked
cargo run -p cingulate-vectors --example generate_automation_cards_vectors --locked -- --check
```
