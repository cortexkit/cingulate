# Spending Tracker search card as served, v1

Served samples of Spending Tracker (`reserved:astrocyte`) search card as
Cingulate serves it: the paired phone `consent.list_pending`,
`consent.get` and `consent.watch_pending` first item, the paired desktop and
local desktop `consent.get` pending readbacks, then after the requester's
`consent.withdraw` (the call stopped and cancelled) the phone `consent.get`
and the phone watch second item, and after a phone `allow_once` answer the
phone `consent.get` settled view.

The filing is copied verbatim as JSON from astrocyte tag `budget-card-wait-v1`
(commit `730c9861105f68c76d53714279b9ce3ff6716775`):

- `crates/astrocyte-module/test-vectors/budget-card-wait-v1/search-card.json`
  (sha256 `d234cabc55aa7e9011ca15b6b1b2d150507fd0d182072979daf138299b1a582c`),
  whose `filing` member is the exact `consent.request`, becomes
  `filing-search.json` (the upstream file holds the filing plus its own
  `reply`, `request` and `spender_principal`; only the `filing` member is
  filed here, parsed-equal to the upstream bytes).

Verify the source before re-recording:

```sh
sha256sum .cortexkit/internal-docs/contract-ref/budget-card-wait-v1/search-card.json
# d234cabc55aa7e9011ca15b6b1b2d150507fd0d182072979daf138299b1a582c
```

What the apps see (quoted from the served phone `consent.get` pending reply,
which is byte-identical on the paired desktop and local desktop routes):

- title: "Spending limit reached"
- prompt: "Your $1.00 daily limit is reached. This needs about $2.00 more. Allow once runs this search. If the agent has stopped waiting, it runs when the agent resumes it."
- facts: "Daily limit" "$1.00", "Spent today" "$0.00", "This needs about" "$2.00"
- options: "Allow once" (`allow_once`, grant) and "Don't allow" (`deny`, decline)
- no-answer: "The spend stays blocked while it exceeds the limit." (served as `noAnswer`)
- scope: `spend_kind: "limit"` with `limit: "overall"` and no `media` object
- target: `{"kind":"spend","label":"Spending Tracker"}`, `requesterName` "Spending Tracker", `requesterLabel` the raw principal `reserved:astrocyte`
- presence: the filing carries `require_presence: true`, served as `requirePresence: true` on every operator route

Routes come only from the daemon stamp, never from a request body, reusing the
`consent-requester-astrocyte-media-v1.3` route helpers. The filer is
`reserved:astrocyte` with a fixed provider session. The local Alfonso Desktop
route is `direct` stamped `operator_app: alfonso-desktop` (version 5), as in
the existing desktop samples. The paired desktop route is
`reserved:callosum` with harness `fed-app:11111111111111111111111111111111`
through Connected Devices, federated peer class `app`, as in the existing
paired desktop samples. The paired phone route is `reserved:callosum` with
harness `fed-phone:11111111111111111111111111111111` through Connected
Devices, federated peer class `phone`, with the production build mark
(`peer_build: "production"`) the existing phone samples carry. Generic
`consent` cards need no approval feature, so desktop, paired desktop and phone
declare no `clientFeatures`, matching what the shipped desktop declares for
these cards in the existing samples.

Presence is read from the filing, never inferred from the card type. The
filing requires the person's check, so the phone settles with the production
verified mark: the phone `allow_once` answer sends
`"userPresence": "verified"` and settles with `presence: "verified"` and the
stamped `answeredDevice`, with no `operator.confirm` prompt on the phone
route. The requester withdraw needs no presence check.

Two isolated stores keep the two settlements apart, so every id is `el_1`.
The clock starts at 10,000 ms and the change-log instance is pinned to
`0123456789abcdef0123456789abcdef`, so the recorded bytes are reproducible.
The `search-*` store holds the pending readbacks and the requester withdraw
(the call stopped and cancelled). The `search-answered-*` store holds a fresh
filing of the same params and the phone `allow_once` settlement. Elicitation
ids and watch cursors therefore repeat across the two stores.

The requester withdraw settles the pending card as `withdrawn` with
settlement time and no `answered_choice_id`. The phone `consent.get` after
the withdraw returns the same withdrawn card with the same visible text.
The phone watch second item after the withdraw is a `changed` item with
`state: "withdrawn"` (cursor version 2); no `removed` item is emitted at
withdraw time. A `removed` item only appears after retention pruning, which
this set does not advance to. The phone `allow_once` answer in the second
store settles the card as `answered` with `answeredChoiceId: "allow_once"`,
`presence: "verified"` and the same visible text.

| Files | What they show |
|---|---|
| `filing-search.json` | Verbatim upstream search filing (input for every card here). |
| `search-filing-{request,reply}.json` | Filing the card as `reserved:astrocyte`; reply carries the new id. First store. |
| `search-phone-list-{request,reply}.json` | Paired phone `consent.list_pending`; lists the pending card. First store; phone route. |
| `search-phone-get-{request,reply}.json` | Paired phone `consent.get`; returns the pending card. First store; phone route. |
| `search-phone-watch.json` | Paired phone `consent.watch_pending` changed item for the filed card. First store; phone route. |
| `search-paired-get-{request,reply}.json` | Paired desktop `consent.get`; same pending card as the phone get. First store. |
| `search-desktop-get-{request,reply}.json` | Local desktop `consent.get`; same pending card as the phone get. First store. |
| `search-withdraw-{request,reply}.json` | Requester `consent.withdraw` on the pending card; reply is the withdrawn record. First store. |
| `search-phone-get-withdrawn-{request,reply}.json` | Paired phone `consent.get` after the withdraw; the withdrawn card with the same visible text. First store; phone route. |
| `search-phone-watch-withdrawn.json` | Paired phone `consent.watch_pending` second item after the withdraw; `changed` with `state: "withdrawn"`. First store; phone route. |
| `search-answered-filing-{request,reply}.json` | Filing the same card as `reserved:astrocyte` in the answer store; reply carries the new id. Second store. |
| `search-answered-phone-answer-{request,reply}.json` | Paired phone answers `allow_once` with `"userPresence": "verified"`; settles with presence `verified`. No `operator.confirm` file: the handler never prompts the phone route. Second store; phone route. |
| `search-answered-phone-get-{request,reply}.json` | Paired phone `consent.get` after the answer; the settled `answered` card. Second store; phone route. |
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
CK_EMIT_ASTROCYTE_CARD_WAIT_VECTORS=1 cargo test --locked -p cingulate-vectors --test consent_requester_astrocyte astrocyte_card_wait_search_cards_match_real_handler -- --exact
```
