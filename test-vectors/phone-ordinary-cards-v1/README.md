# Ordinary cards a phone answers without a signature

One set of handler-generated stories for the four card kinds a phone answers
without a signature: `consent`, `tool_permission`, `macos_permission` and
`sandbox_escape`, plus refusals. The rules are in the
[v1 phone contract](../../docs/contracts/consent-phone-v1.md), the
[v2 phone contract](../../docs/contracts/consent-phone-v2.md) and
[What an app may ignore](../../docs/contracts/consent-phone-v2.md#what-an-app-may-ignore-0720).

Every step carries a `story` member. It is the short name in the first column
below, the same for all steps of one story and unique within the file, so a
consumer can group failures by story while replaying a file in order. Steps of
one story are consecutive in `steps`.

| Story | File | What it shows |
|---|---|---|
| `allowed and read back` | `consent.json` | Filed by `reserved:cerebellum`, listed and fetched as `pending` with `default: "deny"`; `allow_once` gives `ok: true, alreadyAnswered: false`, `state: "answered"` and `answeredDevice` of this phone. Requester `consent.get` reads `state: "answered"`, `answered_choice_id: "allow_once"` and `answered_device`. |
| `declined` | `consent.json` | `deny` gives `ok: true, alreadyAnswered: false` with phone `state: "answered"` and `answeredChoiceId: "deny"` (v1 has no `"declined"` state); requester reads `answered_choice_id: "deny"`. |
| `presence check on approval` | `consent.json` | On a `requirePresence: true` card, `allow_once` without `userPresence` returns `ok: false, code: "elicitation_presence_required"` with the card still `pending`; with `userPresence: "verified"` it answers with `presence: "verified"`. A second such card is declined with `deny` and no check, without `presence` recorded. |
| `the same answer twice` | `consent.json` | First `allow_once` returns `alreadyAnswered: false`; repeating `allow_once` returns `ok: true, alreadyAnswered: true` with the unchanged card; answering `deny` afterwards returns `ok: false, code: "conflict"` and keeps `answeredChoiceId: "allow_once"`. |
| `answered by another device` | `consent.json` | `other_phone` answers `allow_once` first; this phone's `deny` then gets `conflict` with `answeredChoiceId: "allow_once"` and `answeredDevice` naming `other_phone`'s fingerprint. (Repeating `allow_once` instead would return `alreadyAnswered: true`, because retries match on choice, not device.) |
| `withdrawn then answered` | `consent.json` | Requester `consent.withdraw` reads `state: "withdrawn"`; phone `consent.answer` then gets `ok: false, code: "conflict"` with card `state: "withdrawn"` and no `answeredChoiceId` or `answeredDevice`. |
| `expired then answered` | `consent.json` | Clock moves to exact `expiresAtMs`; `consent.answer` gets `ok: false, code: "conflict"` with `state: "expired"` and `answeredAtMs == expiresAtMs`. Phone `get` and requester `get` both read `state: "expired"` with no chosen option. |
| `changed content replaces the card` | `consent.json` | Refiling one `dedup_key` with only `title` changed withdraws the old card and mints a new id. Old card reads `withdrawn`, `list_pending` lists only the new id, answering the old id gives `conflict` (`withdrawn`), and the new id still gets `state: "pending"` with the new title. |
| `same content refreshes expiry` | `consent.json` | Refiling identical content and `dedup_key` with `expires_in_ms` raised from 60,000 to 180,000 returns the same id; `createdAtMs` is unchanged and `expiresAtMs` moves 120,000 ms later, card still `pending`. |
| `no-answer and every-computer text` | `consent.json` | A `no_answer` filing is served as `noAnswer` and an `applies_to: "every_computer"` filing as `appliesTo: "every_computer"` on both `consent.get` and `consent.list_pending`; `default` and `onExpiry` stay decline/deny. |
| `unknown id` | `consent.json` | On `"el_unknown_orchard"`, `consent.get` is a transport refusal `elicitation_not_found` (no `result`), while `consent.answer` returns result `{"ok": false, "code": "not_found"}` with no `elicitation`. |
| `an unoffered choice` | `consent.json` | Answering `allow_always` (not among the card's options) on a pending card is a transport refusal `elicitation_invalid_choice`; phone `get` afterwards still shows `state: "pending"` with no `answeredChoiceId`. |
| `a fonso's three choices` | `tool-permission.json` | Three asks from Cedar's `reserved:aft` head scope get as `Fonso permission`, `pending`, options `allow_once`/`allow_scope`/`deny`, no expiry. Answering `allow_once`, `allow_scope` and `deny` each gives `ok: true, alreadyAnswered: false`, `state: "answered"`, `answeredBy: "user"` (`deny` adds `code: "access_declined"`; phone omits `answeredDevice`). Requester reads `state: "settled"`, `outcome`, `answered_by: "user"` and `options: []`. |
| `escalated by head with note` | `tool-permission.json` | Worker's ask (River) is escalated by `head_relay` with a note (`ok: true`). Phone `get` shows `Worker permission`, `pending`, `escalationNote` and a `Fonso's note` fact, `subject.label: "Cedar"` with `viaWorker: true`, no `escalate` option. Phone `allow_once` settles it; requester reads `settled` / `outcome: "allow_once"`. |
| `still on head leg` | `tool-permission.json` | For a worker ask never escalated, phone `get` is transport refusal `elicitation_not_found` and phone `answer` returns `{"ok": false, "code": "access_wrong_leg"}` (no `elicitation`). Requester still reads `state: "pending:head"` with no `outcome`. |
| `the same answer twice` | `tool-permission.json` | First `allow_once` returns `alreadyAnswered: false`; repeating `allow_once` returns `ok: false, code: "conflict"` with the committed card (`answeredChoiceId: "allow_once"`, `answeredBy: "user"`) and no `alreadyAnswered`. |
| `withdrawn then answered` | `tool-permission.json` | Requester `consent.withdraw` reads `state: "refused:access_withdrawn"` and `outcome: "access_withdrawn"`. Phone answer afterwards gets `conflict` with card `state: "withdrawn"` and no `answeredChoiceId` or `answeredBy`. |
| `quick session choices` | `tool-permission.json` | Quick-session card shows `Session permission` with only `allow_once` and `deny`. `allow_scope` returns `ok: false, code: "elicitation_choice_not_offered"` with card still `pending`; `allow_once` then succeeds. |
| `presence check on approval` | `tool-permission.json` | `tool_permission` accepts `require_presence: true` (`get` shows `requirePresence: true`). `allow_once` without `userPresence` gets `elicitation_presence_required` (`pending`); with `userPresence: "verified"` it answers with `presence: "verified"`. |
| `informational card lifecycle` | `macos-permission.json` | Listed and fetched with `kind: "macos_permission"`, `options: []` and no `default`. Answering `allow_once` returns `ok: false, code: "elicitation_invalid_choice"` (`pending`). Requester `withdraw` reads `state: "refused:access_withdrawn"`; phone `get` then shows `state: "withdrawn"`, `code: "access_withdrawn"`, no `answeredChoiceId`, and `list_pending` is empty. |
| `run once` | `sandbox-escape.json` | With `sandbox-escape-approval` in `clientFeatures`, options are `run_once`/`decline` (`default: "decline"`). `run_once` on this production phone answers `ok: true, alreadyAnswered: false`, `state: "answered"`, `answeredChoiceId: "run_once"` and `answeredDevice`; requester reads `answered_choice_id: "run_once"`. Since 0.80.0 the card says `requirePresence: false`, because a tap is enough. If the member is missing, the computer has an older version, so ask for the check. |
| `declined` | `sandbox-escape.json` | `decline` with the feature answers `ok: true, alreadyAnswered: false` with phone `state: "answered"` and `answeredChoiceId: "decline"`; requester reads `state: "answered"`, `answered_choice_id: "decline"`. |
| `always allow these programs` | `sandbox-escape.json` | Declaring `sandbox-escape-always` alongside `sandbox-escape-approval` adds the `always_programs` option and `sandboxEscape.always_programs`; without it both are hidden. Answering `always_programs` with both features gives `ok: true, alreadyAnswered: false` and `answeredChoiceId: "always_programs"`. |
| `presence check on approval` | `sandbox-escape.json` | `requirePresence: true` card: `run_once` without `userPresence` gets `ok: false, code: "elicitation_presence_required"` (`pending`); with `userPresence: "verified"` it answers `ok: true` with `presence: "verified"`. |
| `without approval feature` | `sandbox-escape.json` | With `clientFeatures: []` the card is absent from `list_pending`, `get` refuses transport `elicitation_not_found`, and both `run_once` and `decline` refuse transport `elicitation_sandbox_escape_approval_required`. With the feature the card is still `pending` and `decline` succeeds. |
| `expired then answered` | `sandbox-escape.json` | At `expiresAtMs`, both `run_once` and `decline` with the feature refuse as transport error `elicitation_expired` (no `result`, never `conflict`). Phone `get` shows `state: "expired"`, `answeredAtMs == expiresAtMs` and no `answeredChoiceId`. |
| `the same answer twice` | `sandbox-escape.json` | Repeating `run_once` inside the card's lifetime returns `ok: true, alreadyAnswered: true` and the unchanged card (v1 same-choice retry rule, unlike `tool_permission`'s `conflict`). |
| `no operator rights` | `refusals.json` | From `non_operator_phone`: `list_pending` and `answer` (on both `el_` and `acc_` ids) refuse transport `elicitation_operator_required`. `get` with `elicitationId` instead refuses `elicitation_requester_refused` on `consent` and `elicitation_not_owner` on the permission ask. Both cards stay `pending`. |
| `malformed client features` | `refusals.json` | On `phone`, `clientFeatures` as a string, an array with a number, `null`, an object or a boolean refuses `list_pending`, `get` and `answer` with transport `elicitation_invalid_request` and message `clientFeatures must be an array of strings`. The card stays `pending` in `get` and `list_pending`. |
| `a target with a catalog name` | `target-id.json` | (0.78.0) Service Connections files a card about Mail, then files it again with `target.id: "@example/plugin-mail"`. The reply has the same id, and the open card has the new `target.id` in `list_pending`, in the phone's `get` and in the requester's. |
| `a malformed catalog name` | `target-id.json` | A `target.id` with a space refuses the filing with `elicitation_invalid_request`. |

## How the stories were recorded

All files come from the real `ck_cingulate::Handler` over a fresh scratch SQLite
store per file, with the sweep timer stopped, a fixed wall clock
(`1_800_000_000_000` ms, advanced only where a story expires a card) and a fixed
uptime source. Names, agents, folders and ids are invented (`Cedar`, `River`).

Each file is `{"case": "...", "steps": [...]}`. Every step is one call:

- `story`: the story's short name (table above). All steps of one story carry the
  same value and are consecutive; within a file no two stories share a name.
- `route`: which bound route or relay sent the request (table below).
- `clockMs`: the handler's wall clock in milliseconds when the request ran.
- `request`: the exact JSON request envelope `{"method": ..., "params": ...}`.
- `reply`: the exact JSON reply body. A success envelope is `{"result": ...}`.
  A handler transport refusal is an error frame body `{"code": ..., "message": ...}`
  with no `result` member. A normal answer result with `ok: false` and `code` sits
  inside `result` and is not a transport refusal.

| `route` | Bind stamp |
|---|---|
| `phone` | The production phone route from `answer_routes::phone_bind()` (`test-vectors/answer-any-device-v1`'s phone): principal `reserved:callosum`, harness `fed-phone:11111111111111111111111111111111`, federated scope of peer class `phone` with fingerprint `11111111111111111111111111111111`, `peer_build: "production"`. Almost every operator step uses this route. |
| `other_phone` | A second production phone on the same fleet: the same stamp as `phone` except fingerprint `22222222222222222222222222222222` (used only in `answered by another device`). |
| `non_operator_phone` | Principal `reserved:callosum`, harness `fed-sim:33333333333333333333333333333333` (a simulator build of the phone app), no operator surface. |
| `requester_cerebellum` | Principal `reserved:cerebellum`, ephemeral scope with agent `agent-cedar` (display name `Cedar`). Files and reads `consent` cards. |
| `requester_plexus` | Principal `reserved:plexus`, head scope `sc_cedar_head` (epoch 7) with agent `agent-cedar`. Files the cards of `target-id.json`. |
| `requester_aft` | Principal `reserved:aft`, head scope `sc_cedar_head` (epoch 7) with agent `agent-cedar`. Files and reads `tool_permission`, `macos_permission` and `sandbox_escape` cards. |
| `requester_aft_worker` | Principal `reserved:aft`, worker scope `sc_river_worker` (epoch 3) with agent `agent-river` (display name `River`) and parent head `sc_cedar_head` (epoch 7). |
| `requester_aft_quick` | Principal `reserved:aft`, head scope `sc_quick_session` (epoch 5) with no agent id (a quick session). |
| `head_relay` | Principal `reserved:prefrontal-core`, the core relay that answers on the head leg (`answer: "escalate"` with `answered_by`). |

The phone sends `clientFeatures: []` unless a step needs `sandbox-escape-approval`
or `sandbox-escape-always`; omitting `clientFeatures` or sending `[]` are both
valid. `macos_permission` is filed through an in-process access runtime whose
`is_macos()` is fixed to `true`, so the corpus regenerates byte for byte on macOS,
Linux and Windows.

## Details about the recorded outcomes

Each story's rows above give its specific outcomes; this one cross-cutting rule
applies on top. `tests/phone_ordinary_cards.rs` finds every story by its `story`
member and asserts its facts on replies regenerated from the live handler.

- **`alreadyAnswered` appears only on `ok: true` answers** (`false` on first
  settlement, `true` on an idempotent retry). Every `ok: false` result and every
  transport refusal omits it.

## Regenerate and check

From the repository root:

```sh
cargo run -p cingulate-vectors --example generate_phone_ordinary_cards_vectors --locked
cargo run -p cingulate-vectors --example generate_phone_ordinary_cards_vectors --locked -- --check
```

`SHA256SUMS` covers the five story files and this README.
