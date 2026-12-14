# Spending Tracker media and limit spending cards as served, v1.1

These samples show Spending Tracker (`reserved:astrocyte`) approval cards as
Cingulate serves them, covering the typed spending scopes: four media cards
with `scope.spend_kind: "media"` and a `scope.media` object, plus the two
ordinary limit cards with `scope.spend_kind: "limit"` and no `media` object.
The filings are copied verbatim from astrocyte tag `budget-media-v1.1`
(commit `fe4ba94e954afd88c6031e5b7f7a318c0450b411`):

- `crates/astrocyte-module/test-vectors/budget-media-v1.1/default-ask.card.json`
  becomes `filing-default-ask.json` (wrapped in the `consent.request`
  envelope; the upstream file holds only the params);
- `crates/astrocyte-module/test-vectors/budget-media-v1.1/rule-ask.card.json`
  becomes `filing-rule-ask.json` (same envelope wrapping);
- `crates/astrocyte-module/test-vectors/budget-media-v1.1/allowance-exhausted.card.json`
  becomes `filing-allowance-exhausted.json` (same envelope wrapping);
- `crates/astrocyte-module/test-vectors/budget-media-v1.1/ordinary-limit-only.card.json`
  becomes `filing-ordinary-limit-only.json` (same envelope wrapping).

The two limit filings come from astrocyte tag `budget-owner-v1.3` at the same
commit, and are already `consent.request` envelopes, copied verbatim under new
names:

- `crates/astrocyte-module/test-vectors/budget-owner-v1.3/card-consent-request.json`
  becomes `filing-alfonso-limit.json`;
- `crates/astrocyte-module/test-vectors/budget-owner-v1.3/card-consent-request-overall.json`
  becomes `filing-overall-limit.json`.

v1.1 contains everything in
`../consent-requester-astrocyte-media-v1/` plus the paired-phone files and the
paired-desktop `option-group` answer files below, so readers can move to this
one folder. The desktop, paired-desktop and requester files are the
v1-identical recordings from the first store per case. The phone files come
from a second isolated store per case, where the phone's answer is the initial
settlement; the `option-group` answer files come from a third isolated store
per case, where that answer is the initial settlement. All stores use a scratch
store, the clock starts at 10,000 ms, the change-log instance is pinned to
`0123456789abcdef0123456789abcdef`, and all ids start at `el_1`; the six cards
never share a store, and the second and third stores never share with the
first. Elicitation ids and watch cursors therefore repeat across the three
stores per case.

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

The two limit cards carry `require_presence: true` and default to Decline. The
paired `allow_once` answer follows the presence path the existing paired
samples show: Cingulate asks the daemon for `operator.confirm` on the
answering route, using the card title as the summary, and only a confirmed
check records `presence: "verified"` with the stamped `answeredDevice`.
Decline needs no check. The four media cards carry no `require_presence`
field; their paired `allow_once` answer settles with no `operator.confirm`
prompt, so those cases record no `*-paired-operator-confirm.json` file. This
is the handler's real behaviour; if the filer publishes media filings with
`require_presence`, the set will be recorded again.

The phone answer never asks the daemon for `operator.confirm` on the phone
route: the phone proves the person with its own verified mark. Limit cards
settle from the phone with `"userPresence": "verified"` in the answer params
(the production build mark above is what makes that mark count); media cards
settle from the phone with no presence mark. The recorded phone files show
this: no case records a `*-phone-operator-confirm.json` file. Per-card phone
presence, read from the recorded phone get replies and the (absent) phone
confirm files:

| Card | Phone served `requirePresence` | Phone answer `operator.confirm` |
|---|---|---|
| `default-ask` | omitted (no `requirePresence` member on the served card) | none asked |
| `rule-ask` | omitted (no `requirePresence` member on the served card) | none asked |
| `allowance-exhausted` | omitted (no `requirePresence` member on the served card) | none asked |
| `ordinary-limit-only` | omitted (no `requirePresence` member on the served card) | none asked |
| `alfonso-limit` | `requirePresence: true` on the served card | none asked (answer carries `"userPresence": "verified"`) |
| `overall-limit` | `requirePresence: true` on the served card | none asked (answer carries `"userPresence": "verified"`) |

The shipped desktop sends `consent.answer` with
`clientFeatures: ["option-group"]` on these cards. The
`<case>-paired-desktop-answer-option-group-{request,reply}.json` files record
that exact answer on the paired desktop route in the third store. The extra
member does not change processing for these cards, which carry no option
group: the replies settle exactly like the v1-identical paired answers
(`allow_once`, presence `verified` with the stamped `answeredDevice` on the
two limit cards after the daemon confirms; no presence prompt on the four
media cards).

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
| `filing-alfonso-limit.json` | Verbatim upstream daily-limit filing with `spend_kind: "limit"` (input for the `alfonso-limit` card). |
| `filing-overall-limit.json` | Verbatim upstream monthly-limit filing with `spend_kind: "limit"` (input for the `overall-limit` card). |
| `<case>-filing-{request,reply}.json` | Filing the card as `reserved:astrocyte`; reply carries the new id. One pair per case: `default-ask`, `rule-ask`, `allowance-exhausted`, `ordinary-limit-only`, `alfonso-limit`, `overall-limit`. First store; v1-identical. |
| `<case>-desktop-list-{request,reply}.json` | Local desktop `consent.list_pending`; lists the pending card. First store; v1-identical. |
| `<case>-desktop-get-{request,reply}.json` | Local desktop `consent.get`; returns the pending card. First store; v1-identical. |
| `<case>-desktop-watch.json` | Local desktop `consent.watch_pending` changed item for the filed card. First store; v1-identical. |
| `<case>-paired-list-{request,reply}.json` | Paired desktop `consent.list_pending`; same card as the local list. First store; v1-identical. |
| `<case>-paired-get-{request,reply}.json` | Paired desktop `consent.get`; same card as the local get. First store; v1-identical. |
| `<case>-paired-watch.json` | Paired desktop `consent.watch_pending` changed item; same card. First store; v1-identical. |
| `<case>-paired-answer-{request,reply}.json` | Paired desktop answers `allow_once`. Limit cards settle with presence `verified`; media cards settle with no presence prompt. First store; v1-identical. |
| `alfonso-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the daily-limit answer; summary is the card title. First store; v1-identical. |
| `overall-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the monthly-limit answer. Media cases record no such file: no prompt happens. First store; v1-identical. |
| `<case>-phone-list-{request,reply}.json` | Paired phone `consent.list_pending`; same pending card as the desktop lists. Second store; phone route. |
| `<case>-phone-get-{request,reply}.json` | Paired phone `consent.get`; same pending card as the desktop gets. Second store; phone route. |
| `<case>-phone-watch.json` | Paired phone `consent.watch_pending` changed item; same card. Second store; phone route. |
| `<case>-phone-answer-{request,reply}.json` | Paired phone answers `allow_once`. Limit cases add `"userPresence": "verified"` and settle with presence `verified`; media cases send no presence mark and settle with none. No case records a phone `operator.confirm` file: the handler never prompts the phone route. Second store; phone route. |
| `<case>-paired-desktop-answer-option-group-{request,reply}.json` | Paired desktop answers `allow_once` with `clientFeatures: ["option-group"]`. Settles exactly like the paired answer; the extra member changes nothing for these cards. Third store; paired desktop route. |
| `<case>-requester-get-{request,reply}.json` | Requester `consent.get` after the answer; settled card. First store; v1-identical. |
| `<case>-requester-answers-{request,reply}.json` | Requester `consent.answers`; the answer feed for the card. First store; v1-identical. |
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
CK_EMIT_ASTROCYTE_MEDIA_VECTORS=1 cargo test --locked -p cingulate-vectors --test consent_requester_astrocyte astrocyte_media_phone_cards_match_real_handler -- --exact
```
