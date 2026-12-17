# Spending Tracker media card for a waiting-approvals join, v1.1

Use this set, not [`awaited-work-media-v1`](../awaited-work-media-v1/README.md),
for the waiting-approvals link. v1 rewrote only `scope.agent_id` to `agent-a`
and left the media body's Alfonso-scoped ids (`media.rule.id` and
`media.allowances[0].id`, both with `scope: "alfonso"`) at `example-agent`.
The phone's media reader requires an Alfonso-scoped rule or allowance to
belong to the card's own Alfonso, so it reads v1's card as a plain card and
the waiting row cannot join it. A live card never carries that mismatched
pair. v1.1 rewrites every place the body names its Alfonso, consistently, and
is otherwise recorded exactly as v1. v1 is unchanged.

Served sample of one pending Spending Tracker (`reserved:astrocyte`) media card
as the paired phone sees it, so Agent Coordination's `awaited-work-approvals-v1.1`
waiting row can join a real Approvals card. That recording pins only the card id
`el_sample_spending_01` on the row
`{agentId: "agent-a", cardId: "el_sample_spending_01", job: {module: "media-a", key: "voice-media-job"}, …}`.
This set is the matching card: paired-phone `consent.list_pending`,
`consent.get`, and the `consent.watch_pending` changed item, plus the filing
that produced them.

The filing is the newest Spending Tracker media body already vendored for the
`consent-requester-astrocyte-media-v1.x` sets:
[`../consent-requester-astrocyte-media-v1.3/filing-allowance-exhausted.json`](../consent-requester-astrocyte-media-v1.3/filing-allowance-exhausted.json)
(sha256 `2b4231819b89b2440a7ed35a0195fab624f06307563faf2f593ce9aef9adac28`).
That file is the `consent.request` envelope vendored from astrocyte tag
`budget-media-v1.6` (commit `bb303b9a92047fb5dd32d275fb5454343222b18b`),
`crates/astrocyte-module/test-vectors/budget-media-v1.6/allowance-exhausted.card.json`,
wrapped the same way [`consent-requester-astrocyte-media-v1.3`](../consent-requester-astrocyte-media-v1.3/README.md)
records. It is the only media filing whose bytes changed in that tag; the other
four media filings in v1.3 are the v1.2 bytes. `spend_kind` is `"media"`.

Two normalizations, and no others:

1. Elicitation id. The handler assigns `el_1` (one card, clock 10,000 ms, ids
   start at `el_1`). Every recorded file that contains the JSON string `el_1`
   rewrites that quoted value to `el_sample_spending_01`, which is the card id
   the waiting row pins. The rewrite is the quoted string only, once per file:
   - `filing-reply.json`: `result.elicitation_id`
   - `phone-get-request.json`: `params.elicitationId` (the handler was called
     with `el_1`; the stored request shows the rewritten id)
   - `phone-list-reply.json`: `result.records[0].elicitationId`
   - `phone-get-reply.json`: `result.elicitationId`
   - `phone-watch.json`: `card.elicitationId`
   `filing-allowance-exhausted.json`, `filing-request.json`, and
   `phone-list-request.json` contain no elicitation id, so this rewrite does
   not touch them. The list `revision` is the handler's
   `pending-v1:<count>:<deadline-hash>` and does not include the elicitation
   id, so the rewrite leaves it as the handler wrote it. The watch `cursor`
   is the pinned change-log instance and version, also without the id.
   Replaying the stored get request against a fresh store will not find
   `el_sample_spending_01`: the handler still assigns `el_1`. These files are
   the join fixture, not a replay of that id.

2. Alfonso id. The vendored body names its Alfonso as `example-agent` at
   exactly three paths, and each is rewritten to `agent-a` before the handler
   sees the body:

   | Path in the `consent.request` envelope | Why it names the Alfonso | Old value | New value |
   |---|---|---|---|
   | `params.scope.agent_id` | the card's Alfonso | `example-agent` | `agent-a` |
   | `params.scope.media.allowances[0].id` | allowance with `scope: "alfonso"` | `example-agent` | `agent-a` |
   | `params.scope.media.rule.id` | rule with `scope: "alfonso"` | `example-agent` | `agent-a` |

   Ids of other scopes stay as filed: `params.scope.media.allowances[1].id`
   (`scope: "project"`) is still `example-project`. No other byte changes:
   putting `example-agent` back at those three paths recovers the vendored
   bytes exactly, including the trailing newline. List, get, and watch then
   serve `agent-a` at all three paths because that is the filed scope, not
   because the reply was edited.

The body does not name a job module or key: no `job` object, and no object
carries both `module` and `key`. Those strings are not introduced, so the
waiting row's `media-a` / `voice-media-job` stay on the coordination row and
are not written into the card.

`filing-request.json` is byte-identical to `filing-allowance-exhausted.json`.
It is the normalized vendored body as sent, not a re-serialized compact
envelope: re-serializing would change bytes other than the three Alfonso ids.

Routes come only from the daemon stamp, never from a request body, reusing the
`consent-requester-astrocyte-media-v1.3` phone route helper. The filer is
`reserved:astrocyte` with a fixed provider session. The paired phone route is
`reserved:callosum` with harness `fed-phone:11111111111111111111111111111111`
through Connected Devices, federated peer class `phone`, with the production
build mark (`peer_build: "production"`). Generic `consent` cards need no
approval feature, so the phone declares no `clientFeatures`.

One scratch store. The clock starts at 10,000 ms and the change-log instance
is pinned to `0123456789abcdef0123456789abcdef`, so the recorded bytes are
reproducible. The filing requires the person's check (`require_presence: true`),
served as `requirePresence: true` on the phone card. This set records the
pending card only; it does not answer it.

What the phone sees (quoted from the served `consent.get`, which is the same
card as the list record and the watch item):

- title: "Approve media spending"
- prompt: "Make one 10-second video? Estimated cost $1.12, $1.68 to reserve. This would exceed a media allowance. Allow it once?"
- `requesterName` "Spending Tracker", `requesterLabel` the raw principal `reserved:astrocyte`
- target: `{"kind":"spend","label":"Spending Tracker"}`
- scope: `spend_kind: "media"` with the filed `media` object, and `agent_id: "agent-a"`,
  matching `media.rule.id` and `media.allowances[0].id`
- state: `pending`
- presence: `requirePresence: true`

| Files | What they show |
|---|---|
| `filing-allowance-exhausted.json` | Vendored allowance-exhausted filing with the three Alfonso id paths above rewritten to `agent-a`. |
| `filing-request.json` | The exact bytes filed, byte-identical to `filing-allowance-exhausted.json`. |
| `filing-reply.json` | Handler reply, framed as `{"result":…}`, with the elicitation id rewritten. |
| `phone-list-request.json` | Paired phone `consent.list_pending` call body. Not a result frame. |
| `phone-list-reply.json` | Paired phone `consent.list_pending` reply, framed as `{"result":…}`, listing the pending card. |
| `phone-get-request.json` | Paired phone `consent.get` call body, elicitation id rewritten. Not a result frame. |
| `phone-get-reply.json` | Paired phone `consent.get` reply, framed as `{"result":…}`, the pending card. |
| `phone-watch.json` | Paired phone `consent.watch_pending` changed item. Not framed as `{"result":…}`. |
| `SHA256SUMS` | Hashes of every JSON file and this README. |
| `README.md` | This index and the normalizations above. |

Requests are complete management call bodies. Successful replies
(`filing-reply.json`, `phone-list-reply.json`, `phone-get-reply.json`) are the
handler's exact JSON response bytes and are framed as `{"result":…}`. The
watch file is the exact stream item bytes and is not framed as `{"result":…}`.
See the [phone contract](../../docs/contracts/consent-phone-v2.md#card-picks-and-the-persons-check-0340)
for the phone route and the
[requester contract](../../docs/contracts/consent-requester-v2.md#generic-consent-and-requester-correlation)
for admission and identity.

The integration test regenerates every file and checks the exact file set and
bytes, including `SHA256SUMS`. A second test checks the published filing: no
Alfonso-scoped id says `example-agent`, and the body equals the vendored
source byte for byte apart from the three paths above. To write a new set
after changing the handler:

```sh
CK_EMIT_AWAITED_WORK_MEDIA_V1_1_VECTORS=1 cargo test --locked -p cingulate-vectors --test consent_requester_astrocyte awaited_work_media_v1_1_phone_card_matches_real_handler -- --exact
```
