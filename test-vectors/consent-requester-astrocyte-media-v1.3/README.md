# Spending Tracker media and limit spending cards as served, v1.3

These samples show Spending Tracker (`reserved:astrocyte`) approval cards as
Cingulate serves them, covering the typed spending scopes: five media cards
with `scope.spend_kind: "media"` and a `scope.media` object, plus the two
ordinary limit cards with `scope.spend_kind: "limit"` and no `media` object.
The filings are copied verbatim from astrocyte tag `budget-media-v1.6`
(commit `bb303b9a92047fb5dd32d275fb5454343222b18b`):

- `crates/astrocyte-module/test-vectors/budget-media-v1.6/default-ask.card.json`
  becomes `filing-default-ask.json` (wrapped in the `consent.request`
  envelope; the upstream file holds only the params);
- `crates/astrocyte-module/test-vectors/budget-media-v1.6/rule-ask.card.json`
  becomes `filing-rule-ask.json` (same envelope wrapping);
- `crates/astrocyte-module/test-vectors/budget-media-v1.6/allowance-exhausted.card.json`
  becomes `filing-allowance-exhausted.json` (same envelope wrapping);
- `crates/astrocyte-module/test-vectors/budget-media-v1.6/ordinary-limit-only.card.json`
  becomes `filing-ordinary-limit-only.json` (same envelope wrapping);
- `crates/astrocyte-module/test-vectors/budget-media-v1.6/scoped-limit.card.json`
  becomes `filing-scoped-limit.json` (same envelope wrapping).

The two limit filings come from astrocyte tag `budget-owner-v1.4`
(commit `712a7ded9d1e346bda2d7815b40831b7af3d2699`), and are already
`consent.request` envelopes, copied verbatim under new names:

- `crates/astrocyte-module/test-vectors/budget-owner-v1.4/card-consent-request.json`
  becomes `filing-alfonso-limit.json`;
- `crates/astrocyte-module/test-vectors/budget-owner-v1.4/card-consent-request-overall.json`
  becomes `filing-overall-limit.json`.

Only `allowance-exhausted` changed since the `budget-media-v1.4` source v1.2
uses: it now reports $0.12 left (was $0.32) on the Alfonso video allowance
and the overall day limit, and $1.12 left (was $1.32) on the project media
allowance (`remaining_nanos` 120000000 and 1120000000, `spent_nanos`
1880000000). The other four media filings are byte-identical to the v1.2
inputs, and the two limit filings are the v1.2 bytes unchanged.

v1.3 records the same routes and files as
`../consent-requester-astrocyte-media-v1.2/` for all seven cards: local
desktop, paired desktop (including the `clientFeatures: ["option-group"]`
answer), paired phone from separate stores, and requester get and answers.
Every case uses three isolated stores. The first store per case holds the
desktop and paired-desktop recordings. The second store per case holds the
paired-phone recordings, where the phone's answer is the initial settlement.
The third store per case holds the paired-desktop answer with the shipped
`option-group` member, also as the initial settlement. All stores use a
scratch store, the clock starts at 10,000 ms, the change-log instance is
pinned to `0123456789abcdef0123456789abcdef`, and all ids start at `el_1`;
the seven cards never share a store, and the second and third stores never
share with the first. Elicitation ids and watch cursors therefore repeat
across the three stores per case.

Routes come only from the daemon stamp, never from a request body. The filer
is `reserved:astrocyte` with a fixed provider session. The local Alfonso
Desktop route is `direct` stamped `operator_app: alfonso-desktop` (version 5),
as in the existing desktop samples. The paired desktop route is
`reserved:callosum` with harness `fed-app:11111111111111111111111111111111`
through Connected Devices, federated peer class `app`, as in the existing
paired desktop samples. The paired phone route is `reserved:callosum` with
harness `fed-phone:11111111111111111111111111111111` through Connected
Devices, federated peer class `phone`, with the production build mark
(`peer_build: "production"`) the existing phone samples carry. Generic `consent`
cards need no approval feature, so desktop, paired desktop and phone declare
no `clientFeatures`, matching what the shipped desktop declares for these
cards in the existing samples — except the `option-group` answer files, which
add exactly `clientFeatures: ["option-group"]` to the answer params.

Presence is read from the filing, never inferred from the card type. The
five cards whose filing carries `require_presence: true` require the person's
check; the two filings without that member do not. The paired `allow_once`
answer follows the presence path the existing paired samples show: Cingulate
asks the daemon for `operator.confirm` on the answering route, using the card
title as the summary, and only a confirmed check records `presence: "verified"`
with the stamped `answeredDevice`. Decline needs no check. The two cards
without `require_presence` settle with no `operator.confirm` prompt, so those
cases record no `*-paired-operator-confirm.json` file.

The phone answer never asks the daemon for `operator.confirm` on the phone
route: the phone proves the person with its own verified mark. Presence cards
settle from the phone with `"userPresence": "verified"` in the answer params
(the production build mark above is what makes that mark count); cards without
`require_presence` settle from the phone with no presence mark. The recorded
phone files show this: no case records a `*-phone-operator-confirm.json` file.

Per-card presence, read from the filings and the recorded served cards:

| Card | Filing `require_presence` | Served `requirePresence` on desktop | Served `requirePresence` on phone | Paired-desktop `operator.confirm` | Phone `userPresence` |
|---|---|---|---|---|---|
| `default-ask` | absent (no `require_presence` member) | omitted (no `requirePresence` member on the served card) | omitted (no `requirePresence` member on the served card) | none asked | none sent; settles with no `presence` |
| `rule-ask` | absent (no `require_presence` member) | omitted (no `requirePresence` member on the served card) | omitted (no `requirePresence` member on the served card) | none asked | none sent; settles with no `presence` |
| `allowance-exhausted` | `require_presence: true` | `requirePresence: true` on the served card | `requirePresence: true` on the served card | asked (summary is the card title); settles with `presence: "verified"` | `"userPresence": "verified"`; settles with `presence: "verified"` |
| `ordinary-limit-only` | `require_presence: true` | `requirePresence: true` on the served card | `requirePresence: true` on the served card | asked (summary is the card title); settles with `presence: "verified"` | `"userPresence": "verified"`; settles with `presence: "verified"` |
| `scoped-limit` | `require_presence: true` | `requirePresence: true` on the served card | `requirePresence: true` on the served card | asked (summary is the card title); settles with `presence: "verified"` | `"userPresence": "verified"`; settles with `presence: "verified"` |
| `alfonso-limit` | `require_presence: true` | `requirePresence: true` on the served card | `requirePresence: true` on the served card | asked (summary is the card title); settles with `presence: "verified"` | `"userPresence": "verified"`; settles with `presence: "verified"` |
| `overall-limit` | `require_presence: true` | `requirePresence: true` on the served card | `requirePresence: true` on the served card | asked (summary is the card title); settles with `presence: "verified"` | `"userPresence": "verified"`; settles with `presence: "verified"` |

The shipped desktop sends `consent.answer` with
`clientFeatures: ["option-group"]` on these cards. The
`<case>-paired-desktop-answer-option-group-{request,reply}.json` files record
that exact answer on the paired desktop route in the third store. The extra
member does not change processing for these cards, which carry no option
group: the replies settle exactly like the paired answers (`allow_once`,
presence `verified` with the stamped `answeredDevice` on the five cards that
require presence after the daemon confirms; no presence prompt on the two
cards without `require_presence`).

Operator `consent.get`, `consent.list_pending` and `consent.watch_pending`
changed items carry the same card on every operator route, including the
phone: `requesterLabel` is the raw principal `reserved:astrocyte`,
`requesterName` is "Spending Tracker", and `target` is exactly as filed
(`{"kind":"spend","label":"Spending Tracker"}`). The served `scope` is exactly
as filed on the phone route too, including `spend_kind` and the whole `media`
object where present. Requester `consent.get` and `consent.answers` use
snake_case (`requester_label`, `elicitation_id`) and carry no agent id: the
subject label is `reserved:astrocyte`.

| Files | What they show |
|---|---|
| `filing-default-ask.json` | Verbatim upstream media default-ask filing (input for the `default-ask` card). |
| `filing-rule-ask.json` | Verbatim upstream media rule-ask filing (input for the `rule-ask` card). |
| `filing-allowance-exhausted.json` | Verbatim upstream allowance-exhausted filing (input for the `allowance-exhausted` card). |
| `filing-ordinary-limit-only.json` | Verbatim upstream ordinary-limit-only filing (input for the `ordinary-limit-only` card). |
| `filing-scoped-limit.json` | Verbatim upstream scoped-limit filing (input for the `scoped-limit` card). |
| `filing-alfonso-limit.json` | Verbatim upstream daily-limit filing with `spend_kind: "limit"` (input for the `alfonso-limit` card). |
| `filing-overall-limit.json` | Verbatim upstream monthly-limit filing with `spend_kind: "limit"` (input for the `overall-limit` card). |
| `<case>-filing-{request,reply}.json` | Filing the card as `reserved:astrocyte`; reply carries the new id. One pair per case: `default-ask`, `rule-ask`, `allowance-exhausted`, `ordinary-limit-only`, `scoped-limit`, `alfonso-limit`, `overall-limit`. First store. |
| `<case>-desktop-list-{request,reply}.json` | Local desktop `consent.list_pending`; lists the pending card. First store. |
| `<case>-desktop-get-{request,reply}.json` | Local desktop `consent.get`; returns the pending card. First store. |
| `<case>-desktop-watch.json` | Local desktop `consent.watch_pending` changed item for the filed card. First store. |
| `<case>-paired-list-{request,reply}.json` | Paired desktop `consent.list_pending`; same card as the local list. First store. |
| `<case>-paired-get-{request,reply}.json` | Paired desktop `consent.get`; same card as the local get. First store. |
| `<case>-paired-watch.json` | Paired desktop `consent.watch_pending` changed item; same card. First store. |
| `<case>-paired-answer-{request,reply}.json` | Paired desktop answers `allow_once`. Presence cards settle with presence `verified`; the two cards without `require_presence` settle with no presence prompt. First store. |
| `allowance-exhausted-paired-operator-confirm.json` | Daemon `operator.confirm` body for the allowance-exhausted answer; summary is the card title. First store. |
| `ordinary-limit-only-paired-operator-confirm.json` | Daemon `operator.confirm` body for the ordinary-limit-only answer; summary is the card title. First store. |
| `scoped-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the scoped-limit answer; summary is the card title. First store. |
| `alfonso-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the daily-limit answer; summary is the card title. First store. |
| `overall-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the monthly-limit answer. The two cards without `require_presence` record no such file: no prompt happens. First store. |
| `<case>-phone-list-{request,reply}.json` | Paired phone `consent.list_pending`; same pending card as the desktop lists. Second store; phone route. |
| `<case>-phone-get-{request,reply}.json` | Paired phone `consent.get`; same pending card as the desktop gets. Second store; phone route. |
| `<case>-phone-watch.json` | Paired phone `consent.watch_pending` changed item; same card. Second store; phone route. |
| `<case>-phone-answer-{request,reply}.json` | Paired phone answers `allow_once`. Presence cases add `"userPresence": "verified"` and settle with presence `verified`; the two cards without `require_presence` send no presence mark and settle with none. No case records a phone `operator.confirm` file: the handler never prompts the phone route. Second store; phone route. |
| `<case>-paired-desktop-answer-option-group-{request,reply}.json` | Paired desktop answers `allow_once` with `clientFeatures: ["option-group"]`. Settles exactly like the paired answer; the extra member changes nothing for these cards. Third store; paired desktop route. |
| `<case>-requester-get-{request,reply}.json` | Requester `consent.get` after the answer; settled card. First store. |
| `<case>-requester-answers-{request,reply}.json` | Requester `consent.answers`; the answer feed for the card. First store. |
| `SHA256SUMS` | Hashes of every JSON file and this README. |
| `README.md` | This index and reproduction instructions. |

Requests are complete management call bodies. Successful replies are the
handler's exact JSON response bytes. Watch files are the exact stream item
bytes. See the [phone contract](../../docs/contracts/consent-phone-v2.md#card-picks-and-the-persons-check-0340)
for the presence check and the
[requester contract](../../docs/contracts/consent-requester-v2.md#generic-consent-and-requester-correlation)
for admission and identity.

The integration test regenerates every file and checks the exact file set and
bytes, including `SHA256SUMS`. To write a new set after changing the handler:

```sh
CK_EMIT_ASTROCYTE_MEDIA_VECTORS=1 cargo test --locked -p cingulate-vectors --test consent_requester_astrocyte astrocyte_media_v1_3_phone_cards_match_real_handler -- --exact
```
