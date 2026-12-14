# Spending Tracker media and limit spending cards as served, v1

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

Every other file is captured through the real handler with a scratch store.
The clock starts at 10,000 ms and the store's change-log instance is pinned to
`0123456789abcdef0123456789abcdef`, so watch cursors are reproducible. All ids
start at `el_1` in each isolated store; the six cards never share a store.

Routes come only from the daemon stamp, never from a request body. The filer
is `reserved:astrocyte` with a fixed provider session. The local Alfonso
Desktop route is `direct` stamped `operator_app: alfonso-desktop` (version 5),
as in the existing desktop samples. The paired desktop route is
`reserved:callosum` with harness `fed-app:11111111111111111111111111111111`
through Connected Devices, federated peer class `app`, as in the existing
paired desktop samples. Generic `consent` cards need no approval feature, so
both desktops declare no `clientFeatures`, matching what the shipped desktop
declares for these cards in the existing samples.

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

Operator `consent.get`, `consent.list_pending` and `consent.watch_pending`
changed items carry the same card: `requesterLabel` is the raw principal
`reserved:astrocyte`, `requesterName` is "Spending Tracker", and `target` is
exactly as filed (`{"kind":"spend","label":"Spending Tracker"}`). The served
`scope` is exactly as filed, including `spend_kind` and the whole `media`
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
| `<case>-filing-{request,reply}.json` | Filing the card as `reserved:astrocyte`; reply carries the new id. One pair per case: `default-ask`, `rule-ask`, `allowance-exhausted`, `ordinary-limit-only`, `alfonso-limit`, `overall-limit`. |
| `<case>-desktop-list-{request,reply}.json` | Local desktop `consent.list_pending`; lists the pending card. |
| `<case>-desktop-get-{request,reply}.json` | Local desktop `consent.get`; returns the pending card. |
| `<case>-desktop-watch.json` | Local desktop `consent.watch_pending` changed item for the filed card. |
| `<case>-paired-list-{request,reply}.json` | Paired desktop `consent.list_pending`; same card as the local list. |
| `<case>-paired-get-{request,reply}.json` | Paired desktop `consent.get`; same card as the local get. |
| `<case>-paired-watch.json` | Paired desktop `consent.watch_pending` changed item; same card. |
| `<case>-paired-answer-{request,reply}.json` | Paired desktop answers `allow_once`. Limit cards settle with presence `verified`; media cards settle with no presence prompt. |
| `alfonso-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the daily-limit answer; summary is the card title. |
| `overall-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for the monthly-limit answer. Media cases record no such file: no prompt happens. |
| `<case>-requester-get-{request,reply}.json` | Requester `consent.get` after the answer; settled card. |
| `<case>-requester-answers-{request,reply}.json` | Requester `consent.answers`; the answer feed for the card. |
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
CK_EMIT_ASTROCYTE_MEDIA_VECTORS=1 cargo test --locked -p cingulate-vectors --test consent_requester_astrocyte astrocyte_media_cards_match_real_handler -- --exact
```
