# Spending Tracker cards as served, v1

These samples show a Spending Tracker (`reserved:astrocyte`) approval card as
Cingulate serves it. The two filings are the Spending Tracker's real filings,
copied verbatim from astrocyte tag `budget-owner-v1.2`:

- `crates/astrocyte-module/test-vectors/budget-owner-v1/card-consent-request.json`
  becomes `filing-alfonso-limit.json`;
- `crates/astrocyte-module/test-vectors/budget-owner-v1/card-consent-request-overall.json`
  becomes `filing-overall-limit.json`.

Every other file is captured through the real handler with a scratch store.
The clock starts at 10,000 ms and the store's change-log instance is pinned to
`0123456789abcdef0123456789abcdef`, so watch cursors are reproducible. All ids
start at `el_1` in each isolated store; the two cards never share a store.

Routes come only from the daemon stamp, never from a request body. The filer
is `reserved:astrocyte` with a fixed provider session. The local Alfonso
Desktop route is `direct` stamped `operator_app: alfonso-desktop` (version 5),
as in the existing desktop samples. The paired desktop route is
`reserved:callosum` with harness `fed-app:11111111111111111111111111111111`
through Connected Devices, federated peer class `app`, as in the existing
paired desktop samples. Generic `consent` cards need no approval feature, so
both desktops declare no `clientFeatures`, matching what the shipped desktop
declares for these cards in the existing samples.

Each card has `require_presence: true` and defaults to Decline. The paired
`allow_once` answer follows the presence path the existing paired samples
show: Cingulate asks the daemon for `operator.confirm` on the answering
route, using the card title as the summary, and only a confirmed check
records `presence: "verified"` with the stamped `answeredDevice`. Decline
needs no check.

Operator `consent.get`, `consent.list_pending` and `consent.watch_pending`
changed items carry the same card: `requesterLabel` is the raw principal
`reserved:astrocyte`, `requesterName` is "Spending Tracker", and `target` is
exactly as filed (`{"kind":"spend","label":"Spending Tracker"}`). Requester
`consent.get` and `consent.answers` use snake_case (`requester_label`,
`elicitation_id`) and carry no agent id: the subject label is
`reserved:astrocyte`.

| Files | What they show |
|---|---|
| `filing-alfonso-limit.json` | Verbatim upstream daily-limit filing (input for the `alfonso-limit` card). |
| `filing-overall-limit.json` | Verbatim upstream monthly-limit filing (input for the `overall-limit` card). |
| `alfonso-limit-filing-{request,reply}.json` | Filing the daily-limit card as `reserved:astrocyte`; reply carries the new id. |
| `alfonso-limit-desktop-list-{request,reply}.json` | Local desktop `consent.list_pending`; lists the pending daily-limit card. |
| `alfonso-limit-desktop-get-{request,reply}.json` | Local desktop `consent.get`; returns the pending daily-limit card. |
| `alfonso-limit-desktop-watch.json` | Local desktop `consent.watch_pending` changed item for the filed card. |
| `alfonso-limit-paired-list-{request,reply}.json` | Paired desktop `consent.list_pending`; same card as the local list. |
| `alfonso-limit-paired-get-{request,reply}.json` | Paired desktop `consent.get`; same card as the local get. |
| `alfonso-limit-paired-watch.json` | Paired desktop `consent.watch_pending` changed item; same card. |
| `alfonso-limit-paired-answer-{request,reply}.json` | Paired desktop answers `allow_once`; presence confirmed. |
| `alfonso-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for that answer; summary is the card title. |
| `alfonso-limit-requester-get-{request,reply}.json` | Requester `consent.get` after the answer; settled card. |
| `alfonso-limit-requester-answers-{request,reply}.json` | Requester `consent.answers`; the answer feed for the daily-limit card. |
| `overall-limit-filing-{request,reply}.json` | Filing the monthly-limit card (same shape, monthly facts and scope). |
| `overall-limit-desktop-list-{request,reply}.json` | Local desktop list for the monthly-limit card. |
| `overall-limit-desktop-get-{request,reply}.json` | Local desktop get for the monthly-limit card. |
| `overall-limit-desktop-watch.json` | Local desktop watch item for the monthly-limit card. |
| `overall-limit-paired-list-{request,reply}.json` | Paired desktop list for the monthly-limit card. |
| `overall-limit-paired-get-{request,reply}.json` | Paired desktop get for the monthly-limit card. |
| `overall-limit-paired-watch.json` | Paired desktop watch item for the monthly-limit card. |
| `overall-limit-paired-answer-{request,reply}.json` | Paired desktop answers `allow_once`; presence confirmed. |
| `overall-limit-paired-operator-confirm.json` | Daemon `operator.confirm` body for that answer. |
| `overall-limit-requester-get-{request,reply}.json` | Requester `consent.get` after the answer. |
| `overall-limit-requester-answers-{request,reply}.json` | Requester `consent.answers` for the monthly-limit card. |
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
CK_EMIT_ASTROCYTE_VECTORS=1 cargo test --locked -p cingulate-vectors --test consent_requester_astrocyte astrocyte_cards_match_real_handler -- --exact
```
