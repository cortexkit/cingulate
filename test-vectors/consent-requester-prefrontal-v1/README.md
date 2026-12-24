# Agent Coordination chat-module requester cards as served, v1 (0.77.0)

These samples show Agent Coordination (`reserved:prefrontal`, or the alias
`reserved:prefrontal-core`) asking whether an invented module the person installed
(`key-guard`) may work in their chats. It is not a CortexKit module. Every response
and refusal is captured from the real Approvals (Cingulate) handler with a scratch
SQLite store. The clock starts at 10,000 ms, answers are recorded at 11,000 ms, and
the change-log instance is `0123456789abcdef0123456789abcdef`, so ids and cursors
are stable. Each scenario uses a fresh store.

The filing in `filing.json` (and every `*-filing-request.json`) defaults to
`deny` ("Don't allow"), has **no `expires_in_ms`** (no deadline: it stays pending
until answered or withdrawn, so no `expiresAtMs`/`expires_at_ms` is served), and
sets card-level `require_presence: true` so every allowing option needs
"Verify it's you". Its `dedup_key` is `chat-module:key-guard`. No identity comes
from request parameters: requester, subject, answering device and Desktop
authority come only from daemon route stamps.

On phone and Desktop cards `subject` is `{"label": "Agent Coordination"}` with no
agent ids, and `requesterName` is `"Agent Coordination"`; `requesterLabel` is the
stamped principal (`reserved:prefrontal` or `reserved:prefrontal-core`). Requester
reads carry `requester_label` and the same agent-free subject.

| Scenario | Recorded behavior |
|---|---|
| `filing.json` | The canonical Agent Coordination module filing used by the scenarios. |
| `phone-approval-*` | Filed on `reserved:prefrontal`'s own route (`el_1`) and served on a paired phone (`consent.list_pending`, `consent.get`), a paired desktop (`consent.get`) and the local desktop (`consent.get`), all identical. A phone approval without `userPresence: "verified"` is refused (`elicitation_presence_required`) and stays pending. The checked phone approval succeeds with `presence: "verified"` and `answered_device`. The requester then reads `consent.get` and `consent.answers` after the phone answer. |
| `paired-approval-*` | A paired desktop (`fed-app:`, through the daemon harness) reads and approves with `allow`. `paired-approval-operator-confirm.json` is the daemon's `operator.confirm` presence check (summary is the card title), and the requester readback records `presence: "verified"`. |
| `desktop-approval-*` | The local desktop (the computer itself, `local-desktop` with `operator_app: alfonso-desktop`, through the daemon harness) reads and approves with `allow`. `desktop-approval-operator-confirm.json` is the local check (`Approve the request shown in Alfonso`). The answer records `answered_surface: "operator_app"` and `presence: "verified"`, and the requester reads `consent.get` and `consent.answers` after the computer answer. |
| `decline-*` | A phone `deny` ("Don't allow") needs no presence mark and settles with `answered_choice_id: "deny"` and no `presence`, as seen by the requester. |
| `replace-*` | A changed filing (the "Tool calls" fact changes) under the same `dedup_key` withdraws `el_1` (`withdrawn`, no answered choice) and opens `el_2` with the new text. The phone's pending list shows only `el_2`. |
| `withdraw-*` | The requester withdraws its open card (`consent.withdraw`); the reply and a later `consent.get` show `state: "withdrawn"` with no answered choice. |
| `core-alias-*` | `reserved:prefrontal-core` files on its own route. `requester_label`/`requesterLabel` keep that spelling while `requesterName` and `subject.label` are `Agent Coordination` and no agent is named. |
| `option-presence-filing-*` | An alternative filing where card-level `require_presence` is omitted and the `grant` option ("Allow") carries `require_presence: true` itself is admitted. |
| `refuse-scope-with-agent-*`, `refuse-scope-no-agent-*`, `refuse-carried-agent-*` | A session scope (with or without an agent id) or a carried agent id is refused with `elicitation_requester_refused`. |
| `refuse-core-scope-*`, `refuse-core-scope-before-decode-*` | The same own-route rule applies to `reserved:prefrontal-core`, and a scope route is refused with `elicitation_requester_refused` even when the filing body would fail decoding. |
| `refuse-wrong-kind-*` | `kind: "flow_decision"` from `reserved:prefrontal` is refused with `elicitation_requester_refused`. |
| `refuse-no-presence-*`, `refuse-presence-false-*` | Card `require_presence` omitted or `false` (with allowing options that don't carry their own check) refuses `elicitation_invalid_request`. |
| `refuse-option-without-presence-*` | Allowing option (`allow`, effect `grant`) without `require_presence` while card `require_presence` is omitted refuses `elicitation_invalid_request`. |
| `refuse-second-allow-option-without-presence-*` | Two `grant` options where only one carries `require_presence: true` (and card `require_presence` is omitted) refuse `elicitation_invalid_request`. |
| `SHA256SUMS` | Hashes of every other file, including this README. |

Requests are complete management call bodies. Successful replies and normal
answer refusals are exact JSON response bytes. Transport refusals use the exact
`code`/`message` pair returned by the handler. See the
[requester contract](../../docs/contracts/consent-requester-v2.md#agent-coordination-module-card-0770).

Regenerate and check the complete corpus, including `SHA256SUMS`, with:

```sh
cargo run --locked -p cingulate-vectors --example generate_consent_requester_prefrontal_vectors
cargo run --locked -p cingulate-vectors --example generate_consent_requester_prefrontal_vectors -- --check
cargo test --locked -p cingulate-vectors --test consent_requester_prefrontal
```
