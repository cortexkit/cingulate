# Ordinary cards answerable from any device, v1

Served samples showing the apps that `at_console` was removed and that an
ordinary card is answerable from every device. They replace the retired
console cases in `../consent-records-v1/` (that folder is left untouched).

The `at-console-refused` case files a `consent.request` carrying `at_console`
and records its refusal as the exact `code`/`message` pair the handler
returns. The three device cases each file a fresh ordinary `kind: "consent"`
card with `require_presence: true` in an isolated store, then record that
route's `consent.get` (which carries `requirePresence` and no `atConsole`),
its `allow_once` answer request and reply, and the requester's `consent.get`
after settlement.

Routes come only from the daemon stamp, never from a request body, reusing the
route helpers of [`consent-requester-astrocyte-media-v1.3`](../consent-requester-astrocyte-media-v1.3/)
and the paired `fed-phone:` / `fed-app:` and local desktop
`operator_app: alfonso-desktop` shapes also used by
[`grant-card-v2.3`](../grant-card-v2.3/). The filer is `direct` with a fixed
provider session. The local Alfonso Desktop route is `direct` stamped
`operator_app: alfonso-desktop` (version 5). The paired desktop route is
`reserved:callosum` with harness `fed-app:11111111111111111111111111111111`
through Connected Devices, federated peer class `app`. The paired phone route
is `reserved:callosum` with harness
`fed-phone:11111111111111111111111111111111` through Connected Devices,
federated peer class `phone`, with the production build mark
(`peer_build: "production"`). Generic `consent` cards need no approval
feature, so desktop, paired desktop and phone declare no `clientFeatures`.

Presence is read from the filing, never inferred from the card type. Every
device card here carries `require_presence: true`, served as
`requirePresence: true` on every operator route. The phone settles with the
production verified mark: the phone `allow_once` answer sends
`"userPresence": "verified"` and settles with `presence: "verified"` and the
stamped `answeredDevice`, with no `operator.confirm` prompt on the phone
route. The paired desktop sends `allow_once` with no `userPresence`; Cingulate
asks the daemon for `operator.confirm` on the answering route, using the card
title as the summary, and only a confirmed check records
`presence: "verified"` with the stamped `answeredDevice`. The local desktop
sends `allow_once` with no presence mark; Cingulate asks the daemon for the
computer's own check on the answering route with the fixed summary
`"Approve the request shown in Alfonso"`, and only a confirmed check records
`presence: "verified"` with `answeredSurface: "operator_app"`. Decline needs
no check.

Three isolated stores keep the three settlements apart, so every id is `el_1`.
The clock starts at 10,000 ms and the change-log instance is pinned to
`0123456789abcdef0123456789abcdef`, so the recorded bytes are reproducible.
The `at-console-refused` case uses a fourth store and records no card.

Wire names are exact: the filing uses snake_case `require_presence`,
`at_console`, `elicitation_id`, `on_expiry`, `material_damage`,
`late_execution`, `expires_in_ms`, `answered_choice_id`; operator reads and
answers use camelCase `elicitationId`, `choiceId`, `userPresence`,
`requirePresence`, `answeredChoiceId`, `answeredDevice`, `answeredSurface`,
`atConsole`, `onExpiry`, `materialDamage`, `lateExecution`, `expiresAtMs`,
`createdAtMs`, `requesterLabel`.

| Files | What they show |
|---|---|
| `at-console-refused-request.json` | `consent.request` carrying `at_console`; refused as an unknown member. Fourth store. |
| `at-console-refused-refusal.json` | The exact refusal `code`/`message` for that filing. Fourth store. |
| `phone-filing-{request,reply}.json` | Filing the ordinary `consent` card with `require_presence: true` as `direct`; reply carries the new id. Phone store. |
| `phone-get-{request,reply}.json` | Paired phone `consent.get`; pending card with `requirePresence: true` and no `atConsole`. Phone store; phone route. |
| `phone-answer-{request,reply}.json` | Paired phone answers `allow_once` with `"userPresence": "verified"`; settles with `presence: "verified"`. No `operator.confirm` file: the handler never prompts the phone route. Phone store; phone route. |
| `phone-requester-get-{request,reply}.json` | Requester `consent.get` after the phone answer; settled `answered` card. Phone store. |
| `paired-filing-{request,reply}.json` | Filing the same ordinary card as `direct` in a fresh store; reply carries the new id. Paired store. |
| `paired-get-{request,reply}.json` | Paired desktop `consent.get`; same pending card as the phone get. Paired store. |
| `paired-answer-{request,reply}.json` | Paired desktop answers `allow_once`; settles with `presence: "verified"`. Paired store; paired desktop route. |
| `paired-operator-confirm.json` | Daemon `operator.confirm` body for the paired answer; summary is the card title. Paired store. |
| `paired-requester-get-{request,reply}.json` | Requester `consent.get` after the paired answer; settled `answered` card. Paired store. |
| `desktop-filing-{request,reply}.json` | Filing the same ordinary card as `direct` in a fresh store; reply carries the new id. Desktop store. |
| `desktop-get-{request,reply}.json` | Local desktop `consent.get`; same pending card as the phone get. Desktop store. |
| `desktop-answer-{request,reply}.json` | Local desktop answers `allow_once`; settles with `presence: "verified"` and `answeredSurface: "operator_app"`. Desktop store; local desktop route. |
| `desktop-operator-confirm.json` | Daemon `operator.confirm` body for the desktop answer; summary is the fixed computer check line. Desktop store. |
| `desktop-requester-get-{request,reply}.json` | Requester `consent.get` after the desktop answer; settled `answered` card. Desktop store. |
| `SHA256SUMS` | Hashes of every JSON file and this README. |
| `README.md` | This index and reproduction instructions. |

Each `*-reply.json` is the handler body and the live frame wraps it as `{"result": body}` (errors on the SDK error channel). See the [phone contract](../../docs/contracts/consent-phone-v2.md#card-picks-and-the-persons-check-0340)
for the presence check and the
[requester contract](../../docs/contracts/consent-requester-v2.md#generic-consent-and-requester-correlation)
for admission and identity.

The integration test regenerates every file and checks the exact file set and
bytes, including `SHA256SUMS`. To write a new set after changing the handler:

```sh
CK_EMIT_ANSWER_ANY_DEVICE_VECTORS=1 cargo test --locked -p cingulate-vectors --test answer_any_device ordinary_cards_are_answerable_from_any_device -- --exact
```
