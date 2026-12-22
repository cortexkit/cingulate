# Backup and Restore requester cards as served, v1

These samples show a Backup and Restore (`reserved:engram`) card asking whether
Laptop may join and read the person's backups. Every response and watch item is
captured from the real Cingulate handler with a scratch SQLite store. The clock
starts at 10,000 ms, answers are recorded at 11,000 ms, and the change-log
instance is `0123456789abcdef0123456789abcdef`, so ids and cursors are stable.
Each scenario uses a fresh store and its card is `el_1`.

The filing in `filing.json` is also the request in every `*-filing-request.json`.
It defaults to `deny`, expires after 24 hours, and requires "Verify it's you"
for approval. `dedup_key` and `binding.request` are
`0123456789abcdef0123456789abcdef`; `binding.computer` is the invented machine
id `fedcba9876543210fedcba9876543210`. The binding is private requester
correlation, not card text. No identity comes from request parameters: the
requester, subject, answering device and Desktop authority come only from daemon
route stamps.

The phone route is a production-stamped paired phone through Connected Devices.
The paired Desktop is a federated `app` route; its approval records the daemon's
`operator.confirm` request and confirmed result. The local Desktop is a direct
route stamped `operator_app: alfonso-desktop`. Phone list/get/watch, paired
Desktop get, and local Desktop get all omit `binding` and any subject agent and
show `requesterName: "Backup and Restore"`. Requester reads retain the exact
binding and likewise have no subject agent.

| Scenario | Recorded behavior |
|---|---|
| `phone-approval-*` | File and repeat the identical filing: both return `el_1`. Phone list/get/watch, paired Desktop get and local Desktop get serve the pending card. A phone approval without `userPresence: "verified"` is refused with `elicitation_presence_required` and leaves the card pending. The checked approval succeeds; requester `consent.get` and `consent.answers` retain the binding and record `presence: "verified"`. |
| `paired-approval-*` | A paired Desktop reads and approves the card. `paired-approval-operator-confirm.json` is the exact daemon presence-check request; the requester readback records verified presence and the unchanged binding. |
| `decline-*` | A phone decline needs no presence mark and settles with choice `deny`. |
| `deadline-*` | The requester's read one millisecond before the deadline is pending; at 24 hours it is `expired`, with no answer or presence. |
| `withdraw-open-*` | The requester withdraws its pending card, producing `state: "withdrawn"` and no answered choice. |
| `withdraw-answered-*` | After a checked phone approval, `consent.withdraw` returns the same answered record; withdrawal cannot erase the answer, presence or binding. |
| `wrong-kind-*` | A `flow_install` filing from `reserved:engram` is refused with `elicitation_requester_refused`; this requester is admitted for `consent` only. |
| `filing.json` | The canonical Backup and Restore filing used by the scenarios. |
| `SHA256SUMS` | Hashes of every other file, including this README. |

Requests are complete management call bodies. Successful replies and normal
answer refusals are exact JSON response bytes. Transport refusals use the exact
`code`/`message` pair returned by the handler. Watch files contain exact stream
item bytes. See the
[requester contract](../../docs/contracts/consent-requester-v2.md#backup-and-restore-requester-0680)
for the requester behavior and the
["Verify it's you" section](../../docs/contracts/consent-requester-v2.md#the-persons-check-on-any-card-0350)
for presence.

Regenerate and check the complete corpus, including `SHA256SUMS`, with:

```sh
cargo run --locked -p cingulate-vectors --example generate_consent_requester_engram_vectors
cargo run --locked -p cingulate-vectors --example generate_consent_requester_engram_vectors -- --check
cargo test --locked -p cingulate-vectors --test consent_requester_engram
```
