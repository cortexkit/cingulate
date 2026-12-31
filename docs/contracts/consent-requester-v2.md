# Consent requester contract, v2

The orchestrator's module id is `prefrontal`. Daemon-stamped principals and
scope owners for Agent Coordination use `reserved:prefrontal`.

Version 2 preserves every v1 operation and body for existing kinds. It adds AFT
permission asks and the optional generic-consent correlation field described below. Pin the [served corpus](../../test-vectors/tool-permission-v1.1/README.md)
and its `SHA256SUMS`; the phone projection is specified in
[consent-phone-v2.md](consent-phone-v2.md). These asks deliberately have no expiry,
retention tombstone, execution report, acknowledgment or settlement-feed entry:
AFT uses durable request/get/await/withdraw and core receives notices.

The `manifest_binding` kind existed through 0.84.0 and is refused as unknown from 0.85.0 on.

A *Fonso*, here and in texts for people, is the long-lived AI agent that a person works
with.

Package and flow-install `consent.request`/`consent.get` also support the optional
[`explanation` and `changes` author texts](consent-card-explanations-v1.md) when
`consent-card-explanations/v1` is declared. The same objects appear unchanged in
app pending lists; they never appear in notices.

## Quick sessions (0.46.0)

A quick session is a daemon-stamped `head` scope with no `agent_id`. Cingulate
records that fact at filing, so it still applies if the filing route closes.
`tool_permission` offers only `allow_once` and `deny` (no `allow_scope`).
`sandbox_escape` offers only `run_once` and `decline`, even if the filing
includes `always_programs`. An attempt to use either omitted choice returns
`elicitation_choice_not_offered` without settling the card. Other admission
rules still apply. Generic `consent` options are the filer's and are not
classified here; signed `grant` cards and vault statement approvals keep their
separate device approval contracts.

## Answer uptime (0.50.0)

Before relying on `answered_uptime_ms`, requesters check for `answer-uptime/v1`
in the serving `cingulate` module's `capabilities.provides` in `catalog.list`.
The field is an unsigned integer: whole milliseconds (truncated) from
`subc_uptime::suspend_inclusive_now()` on the computer whose Approvals holds
the card, not the answering device. Approvals reads it inside the store
transaction that first commits an answer, for every card kind that can be
answered, whether the answer comes from paired phone, paired Desktop, local
Desktop, or a head/core relay.

Requester `consent.get`, `consent.await` and `consent.answers`, the core
`consent.outcomes` feed, and `consent.withdraw` when it returns a card that was
already answered (unchanged, as `consent.get` shows it) use the same
`answered_uptime_ms` spelling. No operator,
phone or desktop reply or watch includes it. The member is omitted for cards
answered before this version, expired and withdrawn cards, and refusals. An
explicitly chosen decline is an answer, not a refusal.

An identical repeat answer, a conflicting answer, a dedup refresh of a settled
card, acknowledgment, await, delayed reads and replays never change the stored
value. If `consent.report_unverified` reopens a `config_plan` card, its next
answer records a new value.

Expiry still uses this computer's wall clock. The store's standard answer
transaction expires a pending finite card whose `expires_at_ms <= now` before
considering the answer. Card kinds with an explicit deadline refusal can reject
the answer earlier. No answer can settle a card at or past its deadline by that
clock. Wall-clock jumps move that check; sleep counts toward it.
`answered_uptime_ms` is the elapsed-time reading for requesters that must not
depend on that clock.

See the [served samples](../../test-vectors/answer-uptime-v1/README.md).

## Federated consent carriers

Since ck-cingulate 0.16.0, Cingulate declares `scope-federated/v1`. An admitted
provider carrying a daemon-stamped `federated` scope may raise `kind: "consent"`
without a local agent id. The subject comes only from the stamp's
`attributes.federated`: `peer_name`, `peer_class`, `peer_fingerprint`, `pairing_id`
and `remote_claim`. No roster fetch, local agent resolution, body-supplied name
or harness string supplies that identity. A present `parent_state` other than
`linked` refuses `elicitation_federated_unlinked`. Other request kinds remain
local-only. Federated routes never inherit local agent, local operator or module
authority. Callosum operator phones and simulator inventory readers use stamped
peer class; unstamped Callosum routes keep the existing harness rules and never
select federated grants.

Only for a card raised on a federated-stamped route, ownership is the admitted
requester principal plus (`peer_fingerprint`, `pairing_id`, `peer_class`,
canonical claim identity). Claim identity includes its kind and is:

- no claim: an explicit claimless identity;
- agent or run: `agent_id` (agent and run remain distinct kinds);
- worker: `owner_module_id` and `worker_ref`;
- flow: all four of `flow_id`, `flow_version`, `flow_install_id`, `flow_code_hash`.

The scope ref/epoch, `peer_name`, worker `on_behalf_of`, `agent_name` and
`flow_name` do not enter that identity. A different provider, pairing, class or
claim cannot collect the card.
Pending `el_` records already persist independently of a route; route closure
cancels its wait, not its card. On a new route with the same paired subject the
provider can get, await, collect answers and acknowledge them through the normal
operations. A rename or re-created claim scope does not orphan a card. Local v1
and v2 ownership remains the principal plus scope owner/ref/epoch, unchanged.
Remote scopes never become targets for local-agent session-ended checks or
local-agent notices.

For federated cards only, `prompt` is an **action phrase**, not a whole sentence.
For example, the provider sends `"prompt":"read your mail."`; for roster name
`Juniper` and stamped agent id `Sage`, Cingulate displays
`“Juniper” says Fonso Sage wants to read your mail.`. Agent and flow ids are
displayed verbatim, not resolved through this computer's local roster. The
stored `subject.federated` contains the stamped facts, with nested protocol keys
unchanged on both phone and requester projections. Its `subject.label` uses the
[federated permissions label](permissions-v1.md#federated-grants), or just the
peer name for a run; no local `subject.agent_id` or `head_agent_id` is emitted.

| Claim | Displayed prompt for action `read your mail.` |
|---|---|
| agent `Sage` | `“Juniper” says Fonso Sage wants to read your mail.` |
| worker with `on_behalf_of: "Sage"` | `“Juniper” says a worker for Fonso Sage wants to read your mail.` |
| worker without attribution | `“Juniper” says one of its workers wants to read your mail.` |
| flow `Morning-digest`, version 3 | `“Juniper” says automation “Morning-digest” (version 3) wants to read your mail.` |
| run for `Sage` | `“Juniper” says a run for Fonso Sage wants to read your mail. (this time only)` |
| no claim | `A program on “Juniper” (no Fonso named) wants to read your mail.` |

Every card adds the fact `“Juniper” is paired with this computer.`. “Cloud” and
“hosted” are never added unless present in the person's roster name.

Since 0.16.1, validated optional names from the stamped claim are shown in quotes
with the id beside them in parentheses. Without a name the sentences above are
unchanged. Names are stored as display data in `subject.federated.remote_claim`,
never used as identity. See the exact named sentences and validation rule in
[consent-card-text-v1](consent-card-text-v1.md#federated-caller-names).

A run card is **one immutable answer per elicitation, for the call that raised
it**, not a standing grant. The provider binds the elicitation id (and its
optional `requester_ref` / private `binding`) to that call and MUST NOT reuse its
answer for another call. Answer recovery remains idempotent until normal ack or
retention: a lost reply may be read again. `requester_ref` is still correlation,
not a dedup key or credential. Cingulate sets `single_use: true`, removes
`duration`, requires exactly one `effect: "grant"` option and otherwise only
`decline` options, and labels the grant
`Allow this time`, with no provider-authored detail. More than one or no grant
choice is refused. The provider's own `effect: "decline"` options and the card's
default are passed through as sent, so a run card's default is still a decline;
silence, expiry and errors never grant. Providers MUST honor single use and
create no standing grant for runs. Cingulate itself creates no standing grants
for any card. Selectors and base-scope liveness remain the provider's obligations
under [permissions/v1](permissions-v1.md#federated-grants).

## Generic consent and requester correlation

To preserve v1 behavior, the generic-consent rule admits `direct` and
`reserved:cerebellum`, `reserved:plexus`, `reserved:broca`,
`reserved:entorhinal`, `reserved:colliculus`, `reserved:astrocyte` and
`reserved:engram` for
`kind: "consent"` only. These requesters use the generic consent body; none can
request `flow_install`, `flow_decision`, `package`, `tool_permission` or
`macos_permission`. Separately, Cerebellum may file `secret_use` under the
dedicated vault-card rules below. A disallowed
kind refuses `elicitation_requester_refused`. Voice and Media files as
`reserved:colliculus` only when the serving Cingulate advertises
`card-requester-colliculus/v1` in `catalog.list`, the Spending Tracker files
as `reserved:astrocyte` only when it advertises `card-requester-astrocyte/v1`,
and Backup and Restore files as `reserved:engram` only when it advertises
`card-requester-engram/v1`, and Agent Coordination files its chat-module
`consent` card only when it advertises `card-requester-prefrontal/v1` (0.77.0,
[rules](#agent-coordination-module-card-0770)); check the matching capability
before filing.
Requester and subject identity come only from the daemon's route stamp, never
from body fields. A nonblank carried agent id is required for reserved requesters
except for the worker admission rule below, a card with `sign_in` ([its rules](#sign-in-button-0740)
refuse one; 0.74.0), `reserved:astrocyte`, `reserved:engram` and `reserved:callosum`, whose
cards carry no subject agent, and Agent Coordination's chat-module card (0.77.0),
whose subject is `Agent Coordination` without agent ids. A `reserved:colliculus` card names the
daemon-stamped carried agent, like the other Carried requesters; a
`reserved:astrocyte` card names the spender and a `reserved:engram` card names
the computers in its card text instead.

**The words on a card must be enough to decide.** `title`, `prompt`, `facts`
and the options' texts name everything that a yes allows, such as an amount or
how long a permission lasts. `scope`, `duration` and `args_digest` are the
filer's own data. An app may draw them in a nicer way, but an app that ignores
them still offers the card's choices
([What an app may ignore](consent-phone-v2.md#what-an-app-may-ignore-0720)).

For `kind: "consent"` from any module already admitted for that kind, a stamp
without an agent id may be a `worker` owned by `reserved:prefrontal`. A plain
local program (`direct`) is no module: on a worker's scope, too, its card's
subject is "an unverified local process", without an agent (0.76.0).
Cingulate resolves its same-owner stamped `parent` through the daemon's
`scope.describe`, using the permission-ask liveness rules in
[Admission and stamped identity](#admission-and-stamped-identity). The parent (a
worker's parent is always its head) must be live at the stamped epoch, with a
nonblank agent id. A missing parent,
a definitively non-live parent or a parent without an agent id refuses
`access_no_head`; unknown or failed liveness refuses `access_unavailable`.
All other missing-agent stamps retain their existing admission behavior.

The subject is the parent's agent, with its name resolved exactly as on the
head's own card. The stamped worker scope, not the head scope, is recorded as
`asker`: a detached card's later `consent_answered` notice targets the worker's
session. Body fields cannot supply either identity. Requester reads and the core
outcome feed include `subject.via_worker: true` for these cards; phone reads use
`subject.viaWorker: true`. The flag is omitted, not false, when not set.
Generic worker cards retain the ordinary generic-consent state machine and
fail-closed expiry when a lifetime is supplied. They ask the user directly; they do not first require an
answer from the head, unlike worker permission asks.

All existing v1 kinds, including generic worker consent, may omit
`expires_in_ms` only when Cingulate advertises `consent-no-expiry/v1` in its
`catalog.list` capabilities. Omission (or null) means no deadline: the card stays
pending until answered or withdrawn, with no expiry fields on requester or
phone reads. A present integer retains v1's 1–86,400,000 ms bounds and fail-closed
expiry. Older versions refuse an omitted lifetime, so the capability check is
required. Await timeouts bound only the call; on a no-deadline card neither await
nor `block_until_ms` gains an expiry cap. Detached generic cards can be answered
arbitrarily later and still produce the usual late-answer notice. Permission
asks continue to forbid expiry fields entirely. The optional execution-report
`reason` for existing kinds follows [v1](consent-requester-v1.md#consentreport_execution).
Generic-consent requesters may report after ack while retained. Cingulate's
`approved_not_executed` / `session_ended` backstop fills in only when no report
exists and the stamped asker scope has definitely ended; requester reports always
replace earlier reports, including the backstop, as specified in v1.

`reserved:callosum`, `reserved:cerebellum`, `reserved:plexus`, `reserved:broca`,
`reserved:entorhinal`, `reserved:colliculus`, `reserved:astrocyte`,
`reserved:engram`, `reserved:prefrontal` and `reserved:aft` may call `consent.request`,
`consent.await`, `consent.get`, `consent.answers`, `consent.ack`, `consent.withdraw`, `consent.report_execution`, `consent.detach` and
`consent.release_inputs`. Get, await, release_inputs,
report_execution, withdraw and detach require the raising owner. `consent.answers`
returns only that owner's answers, and `consent.ack` acknowledges only that
owner's answers. None of these requesters can call phone-only `consent.answer` or
`consent.list_pending`. Among them, only `reserved:prefrontal` may also read the
core-only `consent.outcomes` feed. It can file generic `consent` as described
under [Agent Coordination module card](#agent-coordination-module-card-0770).
Generic `consent` params add two optional top-level fields:

| Field | Rule |
|---|---|
| `requester_ref` | Opaque string of 1–128 printable ASCII characters (bytes `0x20`–`0x7e`), returned unchanged. If present, null, non-string, empty, overlong, control and non-ASCII values refuse `elicitation_invalid_request` with a fixed `requester_ref` field message. Of the other kinds only [`grant`](#grant-cards-0450) can carry it. |
| `single_use` | Optional boolean accepted only for `kind: "consent"`; null and every non-boolean value refuse `elicitation_invalid_request` with `single_use` in the message. Absence means false. Providers must check `catalog.list` for `consent-single-use/v1` before sending it. |

The reference correlates an originating call with a later answer; it supplies
neither identity nor display text. It is stored durably and returned as
`requester_ref` in requester `consent.get`, `consent.await`, `consent.answers`
and the core `consent.outcomes` feed, as well as requester mutation readbacks.
There it is an opaque correlation key exactly as stored on the card. When absent,
the field is omitted. Phone `consent.list_pending`, `consent.get` and answer
readbacks never include it, in either snake_case or camelCase. Acknowledgment
still controls requester reads only; phone get returns settled generic cards until
their payloads are pruned 24 hours after settlement, as specified by the phone
contracts.

It has no uniqueness or deduplication meaning: two cards may share the same
reference. Only `dedup_key` selects a pending card to refresh. Changing or removing
`requester_ref` on an otherwise matching dedup refresh retains the card id and
updates the stored reference; it does not withdraw and replace the card.

`single_use` is stored with the card and returned on requester reads when supplied.
The core outcome feed includes it only when true. It is never added to a phone
projection, so existing phone card bytes are unchanged.

An outcome record includes `late: true` only when `consent.detach` committed before
the card settled. Settlement captures the stored detach state in the same store
transaction that records the outcome; a later clock reading does not affect it. A
dedup refresh clears detachment, so an answer to the re-raised card is not late.
Core may interpret an absent `late` as “settled while the raiser waited” only when
`catalog.list` advertises `consent-outcomes-late/v1`. Without that capability,
absence means the status was not reported.

The [generic-consent v2 served vectors](../../test-vectors/consent-requester-v2/README.md)
cover requests with and without a reference, worker admission and liveness
refusals, requester and phone records, answers/outcomes, and refusal of a
non-consent request. Their `SHA256SUMS` is
generated from actual handler replies. Existing v1 contracts and corpora remain
byte-for-byte unchanged.

Ordinary card outcomes optionally include `answered_surface: "operator_app"`
when answered through a daemon-recognized desktop operator app. The member is
omitted for phone answers, development-local answers, and historical records.
`answered_device` identifies the answering paired device by fingerprint. Phone-style projections
spell the new member `answeredSurface`; neither field takes identity from the
request body. The [outcomes samples](../../test-vectors/consent-outcomes-refs-v1/README.md)
include a desktop answer.

## A question from Connected Devices (0.88.0)

Connected Devices (`reserved:callosum`) files its settings cards as `config_plan`. With
`card-requester-callosum/v1` in Approvals' `capabilities.provides` it may also file
ordinary `kind: "consent"` cards, for example whether a computer that comes back to the
account may use the permissions it had. An older version refuses them with
`elicitation_requester_refused`.

- **Only from the module's own route,** without a scope or a carried agent. A route that
  it holds for a phone or another computer (`fed-…`) is refused, whatever its operator
  stamp says.
- **Every option that allows something needs "Verify it's you",** by `require_presence`
  on the card or on each such option. Otherwise the filing refuses
  `elicitation_invalid_request`. The answer then has `presence: "verified"`.
- The card has no subject agent. Apps show `requesterName: "Connected Devices"`; a
  settings card says "CortexKit settings" (up to 0.95.0 "This computer's settings").
- Everything else is as for other ordinary cards: leave out `expires_in_ms` for a
  question without an end, repeat a filing under its `dedup_key`, take it back with
  `consent.withdraw`. `on_expiry` and `late_execution` are required without an end, too.
- Connected Devices reads the answer with `consent.get` or `consent.await`, for 24 hours
  after it. `consent.answers` and `consent.ack` stay closed to it, and
  `consent.report_unverified` is for `config_plan` only.

See the [samples](../../test-vectors/consent-requester-callosum-v1/README.md).

## Backup and Restore requester (0.68.0)

Backup and Restore files as `reserved:engram` only after checking that the
serving Cingulate advertises `card-requester-engram/v1` in `catalog.list`. It
may file generic `kind: "consent"` cards only. Its cards name no subject agent;
the computers appear in card text instead. The private `binding` is returned on
requester reads but omitted from phone and Desktop cards, which show
`requesterName: "Backup and Restore"`.

A second computer joining the backup uses this filing:

```json
{
  "kind": "consent",
  "title": "Use your backups on another computer",
  "prompt": "Let Laptop use your backups?",
  "target": {"kind": "computer", "label": "Laptop"},
  "facts": [
    {"label": "Computer", "value": "Laptop"},
    {"label": "What it can read", "value": "Everything in all your backups, from all your computers"},
    {"label": "This computer", "value": "Studio keeps backing up as before"}
  ],
  "options": [
    {
      "id": "allow",
      "label": "Let it use my backups",
      "effect": "grant",
      "detail": "Laptop starts backing up too, and your storage limit then counts for both"
    },
    {"id": "deny", "label": "Don't allow", "effect": "decline"}
  ],
  "default": "deny",
  "urgency": "normal",
  "on_expiry": "deny",
  "late_execution": "execute",
  "material_damage": true,
  "require_presence": true,
  "expires_in_ms": 86400000,
  "no_answer": "Laptop can't use your backups. You can ask again.",
  "scope": {"operation": "backup.join"},
  "dedup_key": "0123456789abcdef0123456789abcdef",
  "binding": {
    "request": "0123456789abcdef0123456789abcdef",
    "computer": "fedcba9876543210fedcba9876543210"
  }
}
```

The requester must accept an approval only when the answer has choice `allow`,
`presence: "verified"`, and its own unchanged `binding`, including the matching
`request` and `computer` values. A missing or changed presence mark or binding
is not approval to join the computer. A decline, withdrawal or expiry grants
nothing. In particular, a card without an answer after 24 hours is a no: its
requester read settles as `expired` with no answered choice or presence mark.
The [handler-generated samples](../../test-vectors/consent-requester-engram-v1/README.md)
record these filings, reads, answers, deadline and withdrawals.

## Agent Coordination module card (0.77.0)

(0.77.0) Agent Coordination asks whether a module the person installed, which is
not one of CortexKit's own modules, may work in their chats. It files as
`reserved:prefrontal` and only after checking that the serving Cingulate
advertises `card-requester-prefrontal/v1` in `catalog.list` `capabilities.provides`.
For this principal, `kind: "consent"` is admitted in addition to
`flow_install` and `package`, whose admission and subject rules are unchanged.
No other principal gains this admission.

### Own route and subject

The filing must come from the module's own route: the daemon stamp carries no
session scope and no nonblank carried agent id. A route with a session scope —
even a head or worker scope with no `agent_id` — or a carried agent id is refused
with `elicitation_requester_refused` before the filing body is decoded. Because
`dedup_key` and `consent.withdraw` count per owner and each scope is an owner of
its own, a card on agents' scopes would open one card per scope and could not be
closed for the others together. File one card per installed module with its own
`dedup_key` (for example `chat-module:<module_id>`).

The card is about the module's question, never about an agent. Its `subject` is
exactly `{"label": "Agent Coordination"}` with no `agent_id` or `head_agent_id`
(and no `agentId` or `headAgentId` on phone reads), and `asker` and `head` are
absent. Phone and Desktop cards show `requesterName: "Agent Coordination"` and
show `requesterLabel: "reserved:prefrontal"`; requester reads carry
`requester_label` and no `requesterName`. Ownership is the stamped principal and
bind session as usual, so a card filed on `reserved:prefrontal` is read back
and withdrawn with that principal (and is visible to the core `consent.outcomes`
feed like other cards).

### "Verify it's you" on every allowing choice

Every option that allows something — every option whose `effect` is not
`decline` — must ask for "Verify it's you". A filing satisfies this when its card
carries `require_presence: true`, or when every non-`decline` option carries
`require_presence: true` (which itself requires `effect: "grant"`, so a non-`decline`
option of any other effect needs the card-level flag). A filing by this requester
whose allowing options don't ask for the check — card `require_presence` absent or
`false` and at least one non-`decline` option without `require_presence: true` — is
refused with `elicitation_invalid_request`. The reason: such a yes lets a program
read and change every message of every agent.

The generic ["Verify it's you"](#the-persons-check-on-any-card-0350) answer rules
apply unchanged: an approval without a passing check refuses
`elicitation_presence_required` and leaves the card pending, and a passing
approval records `presence: "verified"`. If an app ignores `requirePresence`,
Cingulate still refuses its unchecked approval. When using option-level
`require_presence` instead of the card-level flag, note that readers that do not
declare the `option-presence` client feature are not offered those choices (and
their attempts to choose them are refused); card-level `require_presence: true`
reaches every reader. A decline needs no check and records no presence.

The requester must accept an approval only when the record's `state` is
`"answered"`, `answered_choice_id` is its allowing option, and `presence` is
`"verified"`, together with its own unchanged correlation data (`binding` or
`requester_ref`) when it filed any. Silence, withdrawal or expiry never allows
the module. Omitting `expires_in_ms` (no deadline, staying pending until answered
or withdrawn) requires the existing `consent-no-expiry/v1` capability.

The module is identified in card text, never in body identity fields, and
`facts` items are closed `{label, value}` string objects (`facts` itself is an
array of them, subject to the ordinary hidden-character replacement and card
size limits). A typical filing with no deadline (only use without `expires_in_ms`
after checking `consent-no-expiry/v1`) is:

```json
{
  "kind": "consent",
  "title": "Allow \"key-guard\" in your chats?",
  "prompt": "Until you answer, key-guard isn't used in any chat.",
  "target": {"kind": "module", "label": "key-guard"},
  "facts": [
    {"label": "Module", "value": "key-guard"},
    {"label": "Program", "value": "/Users/zoe/modules/key-guard/bin/key-guard"},
    {"label": "Your messages", "value": "Can read them and change them before the model sees them"},
    {"label": "Tool calls", "value": "Can stop a tool call before it runs (only bash)"},
    {"label": "If it isn't running", "value": "Your messages wait"}
  ],
  "options": [
    {"id": "allow", "label": "Allow", "effect": "grant"},
    {"id": "deny", "label": "Don't allow", "effect": "decline"}
  ],
  "default": "deny",
  "urgency": "normal",
  "on_expiry": "deny",
  "late_execution": "execute",
  "material_damage": true,
  "require_presence": true,
  "no_answer": "key-guard isn't used in any chat.",
  "scope": {"operation": "chat_module", "module_id": "key-guard"},
  "dedup_key": "chat-module:key-guard"
}
```

Changing the filing's content under the same `dedup_key` withdraws the open card
and files a new card id under the ordinary [content-change rule](consent-phone-v2.md#what-an-app-may-ignore-0720);
an identical repeat returns the same open card id. Once the person allows, the
lasting permission is held under the [`installed_module` holder kind](permissions-v1.md#installed-module-grants-0770)
on the Permissions page. The [handler-generated samples](../../test-vectors/consent-requester-prefrontal-v1/README.md)
record this card served on a paired phone, a paired desktop and the local
desktop, checked approvals on each route, a decline, replacement and withdrawal,
requester reads after phone and computer answers, and every refusal above.

<a id="card-picks-and-the-persons-check-0340"></a>

## The facts of a card's texts (0.89.0)

When Approvals advertises `card-words/v1` in `capabilities.provides`, a `consent`,
`flow_install`, `flow_decision` or `package` filing can include `words`. Keep the
English text. Write both from the same data. What a yes allows, such as a recipient,
amount or time limit, stands in the values, not in the choice of phrase.
Permission asks cover only their own filed texts; see [Request bodies](#request-bodies).

A text in `words` can be:

- `{"code":"daily_limit","values":{…},"module":"spending"}`: a phrase. `values`
  and `module` are optional. See the [rules for codes, modules and values](https://docs.rs/cortexkit-causes/0.1.3/cortexkit_causes/).
  A thing must have a `name` as well as an `id`. Don't send `group` or `started`.
  Without `module` the code is one of yours. Name the module if the phrase comes
  from another one.
- `"as_written"`: show the matching English text as it stands, for example a name
  or address.
- `{"join":"sentences","of":[…]}`: join 1 to 32 texts. Use `sentences`, `paragraphs`,
  `dots`, `commas`, `semicolons` or `lines`. One join can contain another, but go no
  deeper. Inside `of`, use `{"written":"…"}` for text to show unchanged, not
  `"as_written"`. A written part is 1 to 400 characters without control characters.

Cover every text on the card and no others. An empty text needs no entry.

| In `words` | What it covers |
|---|---|
| `title`, `prompt`, `no_answer` | The text of that name. |
| `facts` | `label` and `value` for each fact, in order. |
| `options`, `inputs` | Objects keyed by id. Options have `label`, `detail` and `local_label` where filed. Inputs have `label`. |
| `target`, `sign_in`, `preview`, `transient_preview` | `label` only. |
| `picks` | Keyed by section `key`. Each section has `label`, `item_noun` if filed, and `rows` keyed by row `id`, with `label`, `name` and `detail` where filed. |
| `warnings`, `comparison`, `capabilities`, `dry_run_text` | The card's shape with texts in place of strings people read. Omit comparison rows' `change` tokens. |
| `explanation`, `changes` | `label` only. The author's text stays as written, as do the preview and source bodies. |
| `preview_notes` | Optional list of 1 to 8 phrases about a preview. Allowed only with `preview` or `transient_preview`. Keep the same information in the English preview. |

Keep `words` within 262,144 bytes of JSON; the whole request may have 1,310,720.
Unknown members, bad text forms and `words` on other card kinds are
refused. A missing or extra text is refused with `elicitation_invalid_request`,
`reason: "words_incomplete"` and the path in the message. Leave out `words` if
you can't cover the whole card. A refused filing leaves no card, so file it once
more without `words` if it had them: a card in English is better than none. Where Approvals rewrites the question itself,
as for a remote request, it leaves out `words` and keeps the card in English.

Other `words` under the same `dedup_key` make a new card with a new id. The
facts of `no_answer`, picks with a changed `picks_digest`, and texts that change
in place on a sign-in card follow those texts. A card filed without `words`
never gains them under the same id. An app decides by `id` and `effect`, never by
`words`. Only apps get them: a read of your own card and its answer has no `words`.

## Card picks and "Verify it's you" (0.34.0)

A generic `kind: "consent"` card can ask the person to pick from lists before
approving (for example which calendars a package may read). Since 0.34.0,
`consent-card-picks/v1` in `catalog.list` advertises both picks and the option to
require "Verify it's you" on generic consent. Check for it before sending those
fields on a `consent` card. Before 0.35.0, `require_presence` was exclusive to
`consent`, just like the pick fields.

Only `kind: "consent"` accepts these top-level pick fields:

| Field | Rule |
|---|---|
| `card_picks` | Optional object `{sections: [...]}`, exactly one member. 1–16 sections, at most 500 options in total, serialized size at most 262,144 bytes. Over a bound refuses `elicitation_card_picks_too_large`; any other shape error refuses `elicitation_invalid_request` naming the field. |
| `picks_digest` | Required with `card_picks` and forbidden without it. Opaque string of 1–128 printable ASCII characters (bytes `0x20`–`0x7e`). The requester computes it over its own picks; Cingulate never computes or parses it and compares it byte for byte. |

Each section is a closed object:

| Member | Rule |
|---|---|
| `key` | Required, 1–64 bytes of `a-z`, `0-9`, `_`, `-`, `.`; unique within the card. Answers name sections by it. |
| `kind` | Required, 1–64 bytes of the same characters. Opaque to Cingulate; returned unchanged. |
| `label` | Required, 1–200 bytes, one line: no control characters, no leading or trailing space. Drawn as plain text. |
| `item_noun` | Optional since 0.39.0, 1–40 characters: lowercase ASCII letters with single spaces between words. No leading or trailing space, and no article (`a`, `an`, `the`). An invalid value names `card_picks.sections[i].item_noun` (where `i` is the zero-based section index). |
| `provider_module` | Optional, same grammar as `kind`. Opaque; returned unchanged. |
| `reads` | Optional, same grammar as `kind`. Opaque; returned unchanged. |
| `min`, `max` | Required integers with `0 <= min <= max <= options.length`. |
| `grant` | Optional since 0.78.0: the [permissions that the device signs](#signed-permissions-on-an-ordinary-card-0780) for the ticked options. |
| `options` | Required array of 1–500 closed objects `{id, label}`. `id` follows the `key` grammar and is unique within its section; `label` follows the section `label` rule. Since 0.89.0 an option can have [four more members](#two-layers-in-a-pick-list-0890). |

The fields are stored with the card and returned on requester `consent.get` and
`consent.await` (in snake_case, with display replacement of labels under the
[0.70.0 rule](#hidden-characters-in-card-text-0700)). `picks_digest` stays as filed, even if a `card_picks` label was
changed for display. An in-place `dedup_key` refresh
replaces these fields and `require_presence`; an answer the person built from the old picks then fails as
`elicitation_card_changed` (below), and the card stays open. Changed picks need a
new `picks_digest`. If anything but `item_noun` differs under the same digest,
the refresh withdraws the card and files a new one (0.76.0), because the digest
could no longer tell an answer to the old picks from one to the new.

`item_noun` is display text only. Apps use it for `Choose at least one
<item_noun> first` when Allow is disabled because a section needs a choice, and
fall back to the section label when it is absent. Operator `consent.get`,
`consent.list_pending` and `consent.watch_pending` return it as `itemNoun`, with
the same value. Both wire forms omit it when absent. Leave the noun out of the
requester's `picks_digest`; it has no effect on validation of answers.

<a id="two-layers-in-a-pick-list-0890"></a>

### Two layers in a pick list (0.89.0)

When `card-pick-layers/v1` is in `capabilities.provides`, an option can say that it lies in
another one, for example a mailbox in its mail account. The list stays flat and in the order
in which it's drawn:

```json
{"id":"s1","label":"iCloud · all mailboxes except Junk and Trash","detail":"ada@example.com","name":"iCloud"}
{"id":"s2","label":"iCloud · Inbox","name":"Inbox","in":"s1"}
{"id":"s3","label":"iCloud · Junk","name":"Junk","in":"s1","stays_out":true}
```

| Member | Rule |
|---|---|
| `name` | Optional, follows the `label` rule. What an app shows where the place in the list says the rest. |
| `detail` | Optional, follows the `label` rule. A second line. |
| `in` | Optional, the id of the option that this one lies in. That option has no `in` itself, and the ones that lie in it follow it directly. |
| `stays_out` | `true` or omitted, only beside `in`. A tick on the outer option doesn't include this one. |
| `more` | Optional whole number of 1 or more, never beside `in`. How many options that lie in this one the requester left out, because a card can have only 500. |

- `label` says everything on its own. An app that doesn't know the other members shows only
  it, and the [history](consent-phone-v2.md#history-of-answers-0780) keeps the labels of what was ticked.
- The requester puts all five into its `picks_digest`.
- An answer is a list of ids as before. Cingulate doesn't look at the layers when it checks an
  answer: an app with the flat list can send an outer option together with ones that it
  covers, and the requester passes over those. `max` has to leave room for them, so it's
  best the number of options.

Cingulate checks a card answer in this order and refuses at the first failure.
A refusal records no settlement; the card stays pending and can be answered again.

1. On a card with `card_picks`, the answer must carry `selections` and the echoed
   digest; on any other card, or with a `decline` option, it must carry neither.
   Otherwise `elicitation_invalid_choice`.
2. The echoed digest must equal the stored `picks_digest`, else
   `elicitation_card_changed`.
3. `selections` must be an object whose keys are exactly the card's section keys,
   each mapping to an array of distinct option ids of that section, with a length
   within that section's `min`–`max`. Else `elicitation_pick_invalid`, whose
   message is the JSON object `{"section": "<key>"}`. Sections are checked in
   card order and the first failing one is named (a missing key fails its
   section). When every card section passes but `selections` has keys the card
   doesn't, the lexicographically first extra key is named.
4. On a `require_presence` card, ask the person to "Verify it's you" for
   approval, as described below. This step is last so nobody is prompted for an
   invalid answer.

An accepted pick answer records `selections` exactly as answered (option ids in
the order the app sent them). Requester reads, `consent.answers` and the core
outcome feed return those selections.

The card's own `picks_digest` stays on every read of the card, settled or not.
No separate answered digest is recorded: an accepted answer's echoed digest always
equals it, because a mismatch is refused and a settled card cannot be refreshed.
A decline, an expiry or a withdrawal records no `selections`.

<a id="the-persons-check-on-any-card-0350"></a>

## "Verify it's you" on any card (0.35.0)

Every kind admitted from a requester except `grant` accepts the optional top-level
boolean `require_presence`, even in filing bodies that are otherwise closed. (A
`grant` card is signed on the device, which asks the person itself.) Absence
means false; `null` and other non-boolean values refuse
`elicitation_invalid_request`. Before sending it for any non-`consent` kind,
requesters must check for `card-presence/v1` in `catalog.list`. This does not
change which requesters may file or which surfaces may answer each kind.

| Kind | Approval needs "Verify it's you" | No "Verify it's you" |
|---|---|---|
| `consent` | Every non-`decline` effect, including `grant`, as before | `decline` effect |
| `flow_install`, `package` | `grant` effect | `decline` effect |
| `flow_decision` | `choose` effect | `decline` effect |
| `config_plan` | `approve` (`choose`), when offered | `decline` |
| `secret_use`, `vault_access` | `allow` (`grant`) | `decline` |
| `vault_recovery_passkey` | `allow` (`grant`) | `decline` |
| `sandbox_escape` | `run_once`, `always_programs` when offered (`grant`) | `decline` |
| `tool_permission` | `allow_once`, `allow_scope` (`grant`) | `deny`; `escalate` only hands the question from the head to the person |
| `macos_permission` | None: informational, with no answers | None |

From the trusted Alfonso desktop app, Cingulate asks the daemon for "Verify it's
you" (Touch ID or system password, Windows Hello, or polkit) on the answering route.
The system summary is "Approve the request shown in Alfonso". For
`sandbox_escape`, the [command-specific OS prompt](#local-desktop-sandbox-escape-answers-0510)
satisfies the flag; there is no second prompt. The desktop app does not supply a
presence mark.
From a phone, the answer must carry `userPresence: "verified"` on a route the
daemon stamps `peer_build: "production"`. For a paired desktop, Cingulate
instead calls the daemon's `operator.confirm` on the answering route, using the
card title as the summary. For `sandbox_escape` and permission asks it uses the
[fixed summaries](consent-phone-v2.md#card-picks-and-verify-its-you-0340) of the
local Desktop (0.76.0). Only `confirmed` counts; the App's `userPresence`
field is not proof, and the App does not need a production-build stamp. On
otherwise admissible approvals, a missing proof, a decline, an unavailable
check (including no proven desktop key), or a timeout refuses
`elicitation_presence_required`, except for a failed local Desktop sandbox-escape
check as described below. A tool-permission head relay of `allow_once` or
`allow_scope` also gets this refusal; the head can still deny or escalate.

An accepted approval on a `require_presence` card records `presence: "verified"`
in its answer, including in requester reads and, where supported, in
`consent.answers` and `consent.outcomes`. Decline, expiry and withdrawal record
no presence. A requester that asked for the check should refuse an approving
settlement without that mark: it is the record that the check ran. See the
[handler-generated flow-install samples](../../test-vectors/consent-requester-v2/README.md).

## Everyday cards (0.77.0)

The person decides once, in the settings of Approvals, whether allowing something
everyday (such as a website, a file or a command) needs "Verify it's you" or only
a tap. A module doesn't keep such a setting of its own. It only says that a card is
an everyday one:

```json
{"kind":"consent","title":"Use garden.example","everyday":true}
```

Every kind that takes [`require_presence`](#verify-its-you-on-any-card-0350) takes the
optional top-level boolean `everyday`, even in filing bodies that are otherwise
closed. A `grant` card and a card with `sign_in` take neither. Absence means false;
`null` and other non-boolean values refuse `elicitation_invalid_request` with
`everyday must be a boolean`. Send it only if the serving `cingulate` module's
`capabilities.provides` in `catalog.list` contains `card-check-setting/v1`.

| Filing | `card_check` is `tap` | `card_check` is `tap_and_check` |
|---|---|---|
| `everyday: true` | No check | As with `require_presence: true`, on every device and when a head answers for its worker |
| `require_presence: true`, with or without `everyday` | Check | Check |
| Neither | No check | No check |

Never mark a card that must always ask for the check, such as one about a saved
secret; file that one with `require_presence: true`.

- **The setting counts when a card is read and when it is answered,** not when it is
  filed. If the setting changes while a card is open, the card changes with it. An
  answer without a check that is needed by then refuses
  `elicitation_presence_required`, and the card stays open.
- **Unknown means the stricter value.** Until Approvals has read its settings, and
  whenever it can't, everyday cards need the check.
- **Requester reads return `everyday` as filed,** and never what the setting says.
  `presence: "verified"` is there if the check was needed and passed. An approval of
  an everyday card without it is valid: the person's setting didn't ask for more.
- **A `dedup_key` refresh** that adds or removes `everyday` changes the open card in
  place, like a change of `require_presence`. A check that was passed on a computer
  for the card before it refuses `elicitation_card_changed`.

### `consent.card_check {}`

For a module that checks signed permissions itself and has to know whether the
signature must come with a check:

```json
{"card_check":"tap"}
```

The value is `tap` or `tap_and_check`; it is `tap_and_check` while Approvals can't
read its settings. Ask each time and don't keep the answer. If the call fails, act as
for `tap_and_check`. Only a reserved module (stamped `reserved:<module id>` by the
daemon) may ask, on a route of its own without a session scope. An agent's session, a local program, an app and a paired device are
refused with `elicitation_requester_refused`.

See the [phone contract](consent-phone-v2.md#everyday-cards-0770) and the
[served samples](../../test-vectors/card-check-setting-v1/README.md).

## Which cards the person's apps can show (0.78.0)

An app hides a card that needs a feature it doesn't know. An app that wasn't updated for
a while therefore doesn't show a newer kind of card, and nobody answers it. **So ask
first, before you switch to a newer kind of card.** You can ask if the serving
`cingulate` module's `capabilities.provides` in `catalog.list` contains
`consent-app-features/v1`.

### `consent.app_features {features}`

`features` are the names that an app has to give in `clientFeatures` to get your card. The
[phone contract](consent-phone-v2.md) names them for each kind of card.

```json
{"features":["grant-card","grant-card-alternatives"]}
```

```json
{"apps":[{"kind":"desktop","lacks":[]},{"kind":"phone","lacks":["grant-card-alternatives"]}]}
```

`apps` has one entry for each app that has read the open cards in the last 30 days.

| Member | Meaning |
|---|---|
| `kind` | `desktop` is Alfonso on this computer, `phone` a paired phone, and `other_computer` Alfonso on a paired computer. |
| `lacks` | The features you asked for that the app didn't name last, in the order of your question. |
| `name` (0.86.0) | The name of the paired device that the app runs on, so that you can tell the person where to update the app. It's there only if `lacks` isn't empty and Connected Devices gives a name that can be shown, and never for the app on this computer. |

**What to do with the answer:**

- **Switch to the newer kind when `apps` has an entry and every `lacks` is empty.**
- **Go on with the older kind while `apps` is empty, or while an app lacks something.** Do
  the same if the call fails. Ask again later, for example before your next card: an app
  that was updated names more features as soon as it looks.
- **`apps` is empty at first.** Approvals learns what an app can show only when the app
  looks: when it reads the list with `consent.list_pending` or starts
  `consent.watch_pending`. After an update from a version without this operation, the
  list fills when the person opens an app.
- **An empty `lacks` means that the app shows such cards, not that it may approve them.**
  Whether an answer counts is decided when it's given. A vault card, for example, needs a
  production build of the phone app, and many choices need "Verify it's you".

**What else to know:**

- The app that was seen last comes first. The time that counts for this is up to an hour
  old, because Approvals doesn't write down every look.
- A device that isn't paired any more is left out. If Connected Devices doesn't say
  which devices are paired, all of them stay in the list: waiting too long with the
  newer card is better than a card that nobody sees.
- `name` is for display only, and two devices can have the same one. The answer holds no
  ids or times of devices.
- `features` takes 1 to 32 different strings of 1 to 64 characters each. Anything else,
  any other member included, is refused with `elicitation_invalid_request`.
- Only a reserved module (stamped `reserved:<module id>` by the daemon) may ask, on a
  route of its own without a session scope. An agent's session, a local program, an app
  and a paired device are refused with `elicitation_requester_refused`.
- While Approvals can't open its database, the call is refused with
  `consent_unavailable`. If it can't save the latest features, the query refuses
  `elicitation_store_error` instead of returning an older list. The app's own list
  or watch still works. Approvals keeps the latest report per device in memory
  and retries on the next report or query.

See the [served samples](../../test-vectors/consent-app-features-v1/README.md).

## Which cards still wait (0.88.0)

`consent.get` answers a module only about its own cards. Agent Coordination rings for the
cards of every module, so it has a read of its own. It needs that after a time offline,
before it rings for an old card. It may ask if the serving `cingulate` module's
`capabilities.provides` in `catalog.list` contains `consent-open-cards/v1`.

### `consent.open_cards {ids}`

```json
{"ids":["el_0000000000000042","acc_0000000000000007"]}
```

```json
{"open":[{"id":"el_0000000000000042","expires_at_ms":1799830800000,"round":1}]}
```

`open` names the cards that still wait for the person, in the order asked.
`expires_at_ms` is there if the card has a deadline. `round` is that of the card's last
opening notice and is absent where the notice has none.

An id that isn't in `open` was answered, has ended, is unknown, or waits for a worker's
own agent. In all these cases, don't ring.

- `ids` takes 1 to 64 different strings of 1 to 128 characters each. Anything else, any
  other member included, is refused with `elicitation_invalid_request`.
- Only `reserved:prefrontal` may ask, on a route of its own without a session scope.
  Everybody else is refused with `elicitation_requester_refused`.

## No-answer display text (0.40.0)

Every `consent.request` card kind except `grant` accepts optional top-level
`no_answer`, including otherwise closed filing bodies. File it only if the serving
`cingulate` module's `capabilities.provides` in `catalog.list` contains
`card-no-answer/v1`.

The value is plain display text: a string of 1–200 Unicode characters, on one
line, without leading or trailing whitespace, control characters
(U+0000–U+001F and U+007F–U+009F), or Unicode line and paragraph separators
(U+2028 and U+2029). A bad value, including `null`, refuses
`elicitation_invalid_request` naming `no_answer`.

Requester `consent.get` and `consent.await` return the stored text unchanged as
`no_answer`. An in-place `dedup_key` refresh replaces it or removes it if the
new filing omits it. Phone and desktop read `noAnswer` and show it as plain
text in place of the “If you don't answer” default line. Both projections
omit the field when absent, and apps keep their usual default line. The text
does not select an option or change the default, expiry, or settlement rules.
See the [served samples](../../test-vectors/consent-card-no-answer-v1/README.md).

## Which computers a card applies to (0.41.0)

Every `consent.request` card kind except `grant` accepts optional top-level
`applies_to`, including otherwise closed filing bodies. File it only if the serving
`cingulate` module's `capabilities.provides` in `catalog.list` contains
`card-applies-to/v1`.

The only value is `every_computer`: allowing the card changes every computer
in the person's fleet. Omit the field for a change that applies only to the
computer that filed the card. Any other value, including `null`, refuses
`elicitation_invalid_request` naming `applies_to`. Before 0.72.0, Cingulate
accepted and served any token of `a-z`, `0-9` and `_`.

Requester `consent.get` and `consent.await` return the stored token unchanged
as `applies_to`. Since 0.72.0 a `dedup_key` refresh that adds or removes it
withdraws the card and files a new one, so an answer given for one computer
never counts for all of them. Phone and desktop receive `appliesTo`; they name the
filing computer on every card unless `appliesTo` is `every_computer`. They
never infer this from `scope`. Both projections omit the field when absent.
It changes no default, settlement, expiry or presence rule. See the
[served samples](../../test-vectors/consent-card-applies-to-v1/README.md).

## The service a card is about (0.78.0)

`target` accepts an optional third member `id`: the full catalog name of the plugin
or service that the card is about, such as `@example/plugin-mail`, so that apps can
show its picture. Send it only if `capabilities.provides` contains
`card-target-id/v1`; older versions refuse the filing. It is 1 to 214 visible ASCII
characters without spaces, and anything else is refused with
`elicitation_invalid_request`. Send the name with its publisher: a short name isn't
unique, and would put one publisher's logo on another's card.

It is for the picture only. No rule, digest or comparison of targets depends on it,
so a repeated filing that only adds or changes it updates the open card in place. All
readers get it back as `target.id`. See `target-id.json` in the
[samples](../../test-vectors/phone-ordinary-cards-v1/README.md).

## Temporary previews (0.50.0)

A generic `kind: "consent"` filing may carry `transient_preview: {label,
text}` instead of `preview`: content the person reads on the card before
approving, such as a full Mail draft, that must not stay in Approvals'
history. File it only if the serving `cingulate` module's
`capabilities.provides` in `catalog.list` contains `transient-preview/v1`.
Never fall back to `preview` when the capability is missing.

### Filing

`transient_preview` is a closed object with two string members:

- `label`: 1–120 Unicode characters, without control characters.
- `text`: 1 to 81,920 bytes of UTF-8, counted on the decoded string, so
  JSON escapes in the request don't count. Line breaks, tabs and every other
  character are kept exactly as filed. A filer that shows less than the full
  content must say so at the start of the text, for example `Showing the
  first 80 KiB of 210 KiB`.

Each rule refuses `elicitation_invalid_request` with a message that names the
field and never quotes the label or text:

| Message | Cause |
|---|---|
| `transient_preview requires consent kind` | Any other `kind`. |
| `transient_preview and preview are mutually exclusive` | Both members are present. |
| `transient_preview must be an object with only string label and text members` | Wrong shape, a missing or non-string member, or an extra member. |
| `transient_preview.label must be 1 to 120 characters` | Empty or longer label. |
| `transient_preview.label must not contain control characters` | A control character in the label. |
| `transient_preview.text must be 1 to 81920 bytes of UTF-8` | Empty or longer text. |
| `preview_digest is set by Approvals; file transient_preview instead` | The filing sends `preview_digest` itself. |

### What Approvals keeps

Approvals keeps the label and text only in its process memory, keyed by the
card id, until the card is answered, declined, expired or withdrawn. They are
never written to the store, its audit, logs, notices, the outcomes feed or
any requester read. The stored card keeps only `preview_digest`: the
lowercase hex SHA-256 of the RFC 8785 bytes of `{"label":…,"text":…}`. It
records which content was decided without keeping the content.

A `dedup_key` refresh with the same digest keeps the card (and the
challenges devices already hold). A different digest withdraws the card and
files a new one, as for any changed content on a card that can be allowed. A
filer that wants every call
decided on its own card sends no `dedup_key`. Approvals never returns the
text to the filer; the filer holds its own copy of whatever it will run.

### Requester reads

Requester `consent.get`, `consent.await`, `consent.answers`,
`consent.withdraw` and the `consent.outcomes` feed carry `preview_digest` and
never `transient_preview`, the label or the text.

### Restart withdrawal

If Approvals restarts while such a card is pending, its text is gone. At
startup Approvals withdraws every pending card with a `preview_digest` whose
text it doesn't hold, through the ordinary withdrawal path (state
`withdrawn`, retraction pointer and `withdrawn` notice). Requester reads of
that card add `withdrawn_reason: "preview_unavailable"`. It appears only on
such cards. Operator reads and `card-settled` events never carry it, and of the
notices only `consent_answered` does (0.87.0). The other values are
`access_added` (see [Sign-in button](#sign-in-button-0740); 0.74.0) and
`person_stopped` (see
[When the person stops the Fonso](#when-the-person-stops-the-fonso-01000)), which
operator reads do carry. The filer decides whether to file again.

**The filer gets no `card-settled` event for this.** Like every withdrawal, it only
produces the `prefrontal` one, and `consent.answers` doesn't list the card. So when
Approvals registers again after a restart, read each of your cards that were open with
`consent.get`. Until Approvals has withdrawn them, it refuses calls with
`consent_unavailable`, so the first reply already has the new state.

The person's side (marker, `consent.preview_open` and the answer challenge)
is in [the phone contract](consent-phone-v2.md#temporary-previews-0500). See
the [served samples](../../test-vectors/transient-preview-v1/README.md).

## Send-once choices on complete temporary previews (0.51.0)

When `catalog.list` advertises `transient-preview-once/v1`, a generic
`consent` filing may add `complete: true` to `transient_preview`. This is the
filer's assertion that the text is the whole content the action uses. Don't
set it for excerpts. On a card with that assertion, one option with
`effect: "grant"` may carry `once: true`. For example, an email send card
offers `Send` with `once: true` and `Don't send` with effect `decline` as the
default. The choice approves only this send, not a standing permission.

These rules refuse `elicitation_invalid_request` without quoting the label or
text. All temporary preview limits and the decline default still apply.

| Message | Cause |
|---|---|
| `transient_preview.complete must be true or omitted` | `complete` is present and isn't `true`. |
| `options[].once must be true or omitted` | `once` is present and isn't `true`. |
| `options[].once requires consent kind` | An option carries `once: true` on any other kind. |
| `at most one option may carry options[].once` | More than one option carries `once: true`. |
| `options[].once requires effect grant` | The marked option has an effect other than `grant`. |
| `options[].once requires transient_preview.complete: true` | The card has no temporary preview or its preview does not assert completeness. |
| `preview_complete is set by Approvals; file transient_preview.complete instead` | The filing sends the internal `preview_complete` member directly. |

Approvals stores the completeness and choice flags but not the label or text.
The digest still covers only the label and text. Changing either flag on a
`dedup_key` refresh replaces the card, even when the digest is the same.
Requester reads still return `preview_digest`, not the preview or either flag.
See the [reader contract](consent-phone-v2.md#send-once-choices-on-complete-temporary-previews-0510)
and the [served samples](../../test-vectors/transient-preview-once-v1/README.md).

## A choice with its own check (0.70.0)

When `catalog.list` advertises `option-presence/v1`, a generic `consent` filing
may put `require_presence: true` on an option with `effect: "grant"`. Choosing
it then needs "Verify it's you", while the card's other choices need it only if
the card itself carries `require_presence: true`. Use it when one choice reaches
further than the others. For example, an email card offers "Send" and "Always
allow emails to zoe@example.com", and only the second saves a lasting permission.

```json
{"options":[
  {"id":"approve","label":"Send","effect":"grant","once":true},
  {"id":"always_exact","label":"Always allow emails to zoe@example.com","effect":"grant","require_presence":true},
  {"id":"deny","label":"Don't send","effect":"decline"}]}
```

Before saving anything lasting, check that the record you read back has both this
choice in `answered_choice_id` and `presence: "verified"`. An app that doesn't
support the member gets the card without this option, so the other choices must
make sense without it. The option's label is what the person confirms on a
Desktop; write it so that it stands on its own.

A bad member refuses `elicitation_invalid_request`:

| Message | Cause |
|---|---|
| `options[].require_presence must be true or omitted` | The member is present and isn't `true`. |
| `options[].require_presence requires consent kind` | An option carries it on any other kind. |
| `options[].require_presence requires effect grant` | The option has another effect. |

Changing the member on a `dedup_key` refresh replaces the card. See the
[reader contract](consent-phone-v2.md#a-choice-with-its-own-check-0700) and the
[served samples](../../test-vectors/option-presence-v1/README.md).

## Signed permissions on an ordinary card (0.78.0)

An ordinary card's answer is a choice that counts on one computer. When
`catalog.list` advertises `option-grant/v1`, a `kind: "consent"` filing can offer
more: a permission that the person's device signs, so that it counts on every
computer it names. It can stand behind an option ("Always allow emails to …") and
behind the ticks of a section of [`card_picks`](#card-picks-and-verify-its-you-0340)
("Which Fonsos may use Gmail?"). An app that can't sign still shows and answers the
card. Its answer is the choice for this computer.

### Behind an option

```json
{"id":"always_exact","label":"Always allow emails to anna@example.com","effect":"grant",
 "local_label":"Always allow emails to anna@example.com on this computer",
 "grant":{"record_b64url":"…","payload_b64url":"…",
          "subject_names":{"@example/plugin-gmail":"Gmail"}}}
```

- `grant` and `local_label` require each other. `grant` is closed; only
  `subject_names` is optional. `local_label` follows the rule for `label`. It says
  what an answer without a signature allows, and is all that an app without the
  feature shows.
- `detail`, `prompt` and `facts` are the same for every app, so they must not say that
  the choice counts on several computers. An app that can sign names the computers from
  the record.
- If the choice always needs the check, put
  [`require_presence: true`](#a-choice-with-its-own-check-0700) on the option. Without
  it, an answer without a signature follows the card and, with `everyday`, the
  person's setting.
- At most 3 options of a card can have a `grant`, each with `effect: "grant"` and
  without `once: true`.
- The record and payload are checked as on a [grant card](#grant-cards-0450). Also,
  `decision` is `use`, and the payload has 1 to 16 rows with the same holder.

### Behind the ticks of a section

```json
{"key":"gmail","kind":"agents","label":"Which Fonsos may use Gmail?","min":0,"max":2,
 "provider_module":"plexus",
 "options":[{"id":"cedar","label":"Cedar"},{"id":"marble","label":"Marble"}],
 "grant":{"issuer":"plexus","fleet_id":"…","computers":["…","…"],
   "issued_at_ms":0,"deliver_until_ms":0,"expires_at_ms":null,
   "subject_names":{"@example/plugin-gmail":"Gmail"},
   "access":[{"subject":{"kind":"package","id":"@example/plugin-gmail"},"actions":[{…}]}],
   "records":[{"grant_id":"<32 hex>","holders":{
     "cedar":{"holder":{"kind":"agent","agent_id":"agent-cedar"}},
     "marble":{"holder":{"kind":"agent","agent_id":"agent-marble"},"replaces":["<grant id>"]}}}]}}
```

`grant` and everything in it are closed. All members are required except
`subject_names` and `replaces`.

| Member | Rule |
|---|---|
| `access` | 1–16 payload rows without their holder. |
| `records` | 1–64 entries (32 before 0.82.0). Each becomes one record at most. |
| `holders` | Option ids of this section, each with its holder and the grant ids that its permission replaces. An option stands in one entry at most. An option in no entry can be ticked and gives no signed permission. |

For each entry of `records`, in order, Approvals takes the ticked options. If there
are none, there is no record. Otherwise the record has one row for every ticked
holder and every entry of `access`, `replaces` is the union of theirs, and
`decision` is `use`. The same ticks always give the same bytes. The function that
builds them is `picked` in the crate `cingulate-grant`.

When you file, Approvals builds every record with all its options ticked and checks
it as on a grant card. So no choice can fail a limit later: 64 rows, 16 replaced
permissions, 65,536 bytes of payload.

### For both

- **Issuer.** The record and the payload are issued by the module that files the
  card. Agents and Projects (`reserved:entorhinal`) may also name a section's
  `provider_module`, because it asks for other modules. A paired computer can't file
  permissions here.
- **Holders** are `agent`, `project` or `computer`. **Subjects** are `package`,
  `connection` or `ability`. Secrets, saved keys, bots and automations have cards of
  their own and are refused. Payload versions 1 and 2 are both fine.
- **Names.** `subject_names` has the rules that it has on a grant card.
- **At most 64 permissions in one answer** (32 before 0.82.0)**:** one if any option has a `grant`, plus all
  entries of `records`.
- **Other members.** A card with [`sign_in`](#sign-in-button-0740) can't have
  permissions. `applies_to` and `transient_preview` are fine. `applies_to` says where
  the rest of the card counts; each record names its own computers.
- **Deadline.** The card ends at the earliest `deliver_until_ms` at the latest. A
  later `expires_in_ms` is refused.
- **One permission waits on one card,** as on grant cards. A `grant_id` that waits on
  another card, or was approved, refuses `elicitation_request_conflict`.
- **Filing again under the same `dedup_key`.** Another grant id, issue time, delivery
  deadline or name is no change, and neither is the digest that follows from them. The
  open card keeps its first records and takes over the names. **So act on the
  container that you get, never on the record that you filed last.** Any other
  difference in a permission replaces the card.

**An everyday permission can be given with a tap (0.80.0).** If the answer signs only
one permission, for a plugin, an account connected through it or websites in the agent's
browser, the person's device may sign it without "Verify it's you". For all public websites
at once that needs a device with `cingulate-grant` 0.6.5; an older one asks for the check. Such a container is signed with
the device's second key, which `verify` in `cortexkit-fleet-records` doesn't know and
`verify_tapped` (0.2.4) does. File `require_presence: true` on the card or on the option
if your permission always needs the check. Approvals follows the person's setting on the
computer where the card was filed. Every other computer decides for itself: the module that
enforces the permission there asks its own computer's setting
([`consent.card_check`](#consentcard_check-)), and can keep the permission waiting until
the person signs with the check.

Refusals are `elicitation_invalid_request` and name the member, for example
`options[1].grant.payload_b64url.rows` or
`card_picks.sections[0].grant.records[1].holders.marble.holder`.

### What you read back

`consent.get`, `consent.await` and `consent.answers` add this to an approved card:

```json
{"grant_containers":[{"grant_id":"…","container_b64url":"…"},
                     {"grant_id":"…","section":"gmail","container_b64url":"…"}]}
```

The option's container comes first and has no `section`. The others follow in the
order of the sections and of their `records`. **No `grant_containers` means a choice
for this computer only,** also when the card offered more. Other replies, such as the
one of `consent.withdraw`, never carry the member.

A container has the [form that grant cards have](#containers-with-one-signature-for-the-whole-card-0750),
and its issuer verifies it before applying it. If the issuer is another module, hand
the container to it. Approvals also publishes it to the other computers.

`presence: "verified"` on a signed answer means that Approvals verified the signature,
see the [app's side](consent-phone-v2.md#signed-permissions-on-an-ordinary-card-0780).
The [served samples](../../test-vectors/option-grant-v1/README.md) show every case.

## Sign-in button (0.74.0)

When a service behind a plugin refuses a call because the saved sign-in lacks a
permission, the module that runs the service can file a card whose button opens
that sign-in again. The button is no answer. Approvals stores, checks and serves
its data, and never starts a sign-in. File an `mcp` button only if the serving
`cingulate` module's `capabilities.provides` in `catalog.list` contains
`consent-sign-in/v1`. The `google-workspace` and `slack` forms (0.77.0) need
`consent-sign-in/v2`, which Cingulate declares beside `consent-sign-in/v1`.

A `kind: "consent"` filing takes the optional closed object `sign_in`. For `mcp`
it has these five members:

```json
{"sign_in":{
  "label":"Add access…",
  "provider":"mcp",
  "id":"oauth:mcp:mcp.cloudflare.com-08594bff",
  "resource":"https://mcp.cloudflare.com/mcp",
  "scopes":["account:read","user:read","workers:read","workers:write"]}}
```

For `google-workspace` and `slack` (0.77.0), `sign_in` has `label`, `provider`,
`id` and `scopes` and never `resource`:

```json
{"sign_in":{
  "label":"Add permission…",
  "provider":"google-workspace",
  "id":"oauth:google-workspace",
  "scopes":["https://www.googleapis.com/auth/gmail.modify"]}}
```

| Member | Rule |
|---|---|
| `label` | The button's text: 1–64 characters, not blank, without control characters. Like an option's label, it is stored with [hidden characters](#hidden-characters-in-card-text-0700) replaced. |
| `provider` | `mcp`, `google-workspace` or `slack`. `google-workspace` and `slack` are new in 0.77.0. Any other provider is refused. |
| `id` | The saved sign-in in the vault, at most 200 printable ASCII characters without space. For `mcp`: starts with `oauth:mcp:`. For `google-workspace` or `slack` (0.77.0): exactly `oauth:<provider>` or `oauth:<provider>:<label>` with a nonempty `<label>`, for example `oauth:slack:acme`. So `oauth:google-workspacex`, `oauth:google-workspace:` and an id of another provider are refused. |
| `resource` | Required for `mcp`, and must be omitted for `google-workspace` and `slack` (0.77.0), whose address the vault knows itself. For `mcp`: an absolute `https` URL with a host, at most 2,048 printable ASCII characters, without user info and without a fragment. A space or a backslash isn't part of a URL and is refused. Stored as filed, not normalized. |
| `scopes` | Different strings, each 1–256 characters of RFC 6749's `scope-token` (`%x21 / %x23-5B / %x5D-7E`), together at most 16,384 bytes. 1–512 entries for `mcp`; 1–64 entries for `google-workspace` and `slack` (0.77.0), because the vault takes no more there. Approvals keeps their order. |

### Who may file it, and from where

Only `reserved:plexus` may file `sign_in`, and only from the module's own route:
a route without a session scope and without a carried agent. An agent's scope and
the scope of a paired computer are refused. Both refusals are
`elicitation_requester_refused`, before the filing is decoded.

`dedup_key` and `consent.withdraw` count per owner, and each scope is an owner of
its own. Filed on agents' scopes, one missing permission would give one card per
agent, and the module couldn't close them together when the access is there. Use
one `dedup_key` per saved sign-in.

The card is about the module, not about an agent: its `subject` is
`{"label":"Service Connections"}` without agent ids, unless the filing says who
[asks](#who-asks-0780). Name the agent that met the refusal in `prompt`. The module's
`consent` cards without `sign_in` still need an agent.

### Who asks (0.78.0)

Only when the serving `cingulate` module declares `consent-sign-in-asked-by/v1`, the
filing can name the Fonso that met the refusal, so that apps show its name and picture:

```json
{"asked_by":{"agent_id":"agent_5a3e000000000001"}}
```

- `asked_by` takes no other member. `agent_id` has 1 to 128 letters, digits, `_` or `-`. It is
  accepted only beside `sign_in`; anything else is refused with
  `elicitation_invalid_request`.
- `subject` then has `agent_id` and `head_agent_id` with this id, and the Fonso's name
  of now as `label`. If no name is found, `label` stays the module's name. A retired
  Fonso isn't shown.
- It is only for showing. Owner, rights, notices and the end of the card stay the
  module's, as without it. The [history of answers](consent-phone-v2.md#history-of-answers-0780)
  lists the answer under this Fonso.
- It can change while the card is open, like `prompt`: file again with the next Fonso
  that waits, or without the member.

See the [samples](../../test-vectors/consent-sign-in-asked-by-v1/README.md).

### Rules for the rest of the card

Each of these refuses `elicitation_invalid_request`. No message quotes what was
filed.

| Message | Cause |
|---|---|
| `sign_in requires consent kind` | Any other `kind`. |
| `sign_in cannot be combined with <member>` | The filing also has `card_picks`, `picks_digest`, `transient_preview`, `preview_digest`, `require_presence` (on the card or as `options[].require_presence`), `everyday` (0.77.0) or `applies_to`, whatever its value. |
| `sign_in requires every options[].effect to be decline` | An option could allow something. |
| `sign_in must be an object with exactly label, provider, id, resource and scopes` | Wrong shape, or a missing or unknown member, when `provider` is `mcp` or anything other than `google-workspace` or `slack` (so this is also the refusal when `resource` is missing on `mcp`). |
| `sign_in must be an object with exactly label, provider, id and scopes, plus resource for mcp` | Wrong shape, or a missing or unknown member other than `resource`, on a `google-workspace` or `slack` button. |
| `sign_in.resource is only for provider mcp` | `resource` is present on a `google-workspace` or `slack` button, whatever its value. |
| `sign_in.<member> …` | The member breaks its rule in the table above (`sign_in.scopes must be an array of 1 to 64 strings` for too many or zero scopes on `google-workspace` and `slack`). |

### Changing the open card

A second filing with the same `dedup_key`, when both the open card and the
filing have `sign_in`, updates the card under its id if only `title`, `prompt`,
`facts`, `sign_in` or `asked_by` (0.78.0) differ. This is the one exception to the rule that
[changed content gets a new card](consent-requester-v1.md#updating-or-withdrawing-an-open-card).
The reason: no answer on such a card allows anything, so nobody can say yes to a
text that they haven't read. Every other difference that replaces a card, for
example in `options`, `target` (apart from [`target.id`](#the-service-a-card-is-about-0780)),
`scope` or `urgency`, still replaces it, and so does adding or removing `sign_in`.

The pending list's revision moves on, and `consent.watch_pending` sends a
`changed` item with the new content. The change tells nobody again: Approvals sends
no second pointer and queues no second `escalated` notice, because the person
often comes straight from the sign-in page.

### Closing it with a reason

When the access is there, call `consent.withdraw` with
`reason: "access_added"`. The pending card becomes `withdrawn`, requester reads
carry `withdrawn_reason: "access_added"`, and operator reads carry
`withdrawnReason: "access_added"`, so an app can say what happened. Without
`reason` a withdrawal looks as before.

Only a card with `sign_in` takes `access_added`. The one other value,
[`person_stopped`](#when-the-person-stops-the-fonso-01000) (0.100.0), closes any card.
Every other value or type, and `access_added` on any other card or permission ask,
refuses `elicitation_invalid_request` and changes nothing. A card that is already
settled comes back unchanged, and a card past its deadline expires without a
reason.

Both answers are declines, need no "Verify it's you" and settle the card.
Requester reads return `sign_in` as stored, with `resource` only on an `mcp`
button. What the apps do with the button is in
the [reader contract](consent-phone-v2.md#sign-in-button-0740). See the
[served `mcp` samples](../../test-vectors/consent-sign-in-v1/README.md) and the
[Google Workspace and Slack samples](../../test-vectors/consent-sign-in-v2/README.md)
(0.77.0).

## Hidden characters in card text (0.70.0)

On ordinary filings (`kind` `consent`, `flow_install`, `flow_decision` or
`package`), Approvals replaces hidden characters with U+FFFD, one for one, in
the text a person reads: `title`, `prompt`, `target.label`, `facts` labels and
values, `options[].label` and `options[].detail`, `no_answer`, `preview.label`
and `preview.text`, `card_picks` section and option `label`s, `inputs[].label`,
and on `flow_install`/`package` cards `explanation` and `changes` (`label` and
`text`), `warnings`, `comparison` texts (except `change`), `capabilities`
`label`/`value` and `dry_run_text` strings. Replaced are control characters
except `\n` and `\t`, bidi overrides and isolates (U+202A–U+202E, U+2066–U+2069),
line and paragraph separators (U+2028, U+2029), and U+200B, U+2060–U+2064,
U+FEFF and U+00AD. Joiners U+200C/U+200D, direction marks U+061C/U+200E/U+200F,
variation selectors, tag characters and `\n`/`\t` stay. Existing refusals do
not change: fields that refuse control characters today (such as
`option.label` and `card_picks` labels) still refuse them, and length limits
are checked on the filed text before replacement. Requester readbacks return
the text as stored, with the replacement, and `dedup_key` content comparison
runs after replacement. Ids, `dedup_key`, `requester_ref`, `binding`,
`args_digest`, `scope`, `duration`, `picks_digest`, `preview_digest`,
`transient_preview` (`label` and `text` stay as filed) and statement, install
and source bodies shown as data or checked by digest are not touched. On
`tool_permission` and `macos_permission`, stored fields stay as filed and only
the `prompt` and `facts` Approvals composes are cleaned with the same set.
On `sandbox_escape` (0.76.0), apps get `reason`, `cwd`, `shell` and the paths in
`always_programs` with U+FFFD for the same set and also for `\n`, `\t` and the
direction marks U+061C/U+200E/U+200F, because a path is one line in one order.
Requester reads return them as filed.
On `config_plan` (0.78.0), the texts in `field_texts` (`module_name`, `title`, `from`
and `to`) are replaced like those of an ordinary filing.
Requesters should still clean names from outside sources themselves: U+FFFD
only marks that something was odd, it does not restore the intended name.

## Admission and stamped identity

Only `reserved:aft` may request `tool_permission` or `macos_permission`.
Other requesters refuse `elicitation_requester_refused`, naming the requester.
AFT's ordinary `consent` filings require a daemon-stamped scope and use its stamped agent
identity, including head resolution for workers; retired agents refuse `consent_retired`.
The `tool_permission`, `macos_permission` and `secret_use` admission rules are unchanged.
For permission asks, an absent scope or a scope owned by anything
other than `reserved:prefrontal` refuses `access_not_alfonso`.
The daemon-stamped scope ref, epoch, kind, agent and route harness are recorded;
no body field supplies identity. Workers do not need an agent id.

A `worker` with a stamped `parent` starts in `pending:head`. A missing or
non-live parent refuses `access_no_head`. A `head` or `ephemeral` starts in
`pending:user`. Worker parent liveness is read from the daemon's `scope.describe`,
not route disappearance or a core lookup. The daemon's `not_live` while its
configured owner has not re-synced is unknown, not proof of death. Unknown or
failed liveness at creation refuses `access_unavailable`; for an already-open
ask it leaves the ask pending. The existing maintenance sweep checks pending
head legs and settles definitive head loss as `access_head_gone`. It also
checks the stamped asking session itself, including worker scopes, for every
pending answer leg. Definitive asker loss settles as `access_asker_gone`,
retracts the user card and queues the usual `settled` notice. Each open ask is
checked soon after its filing and then at most every 15 seconds. The probes are
paged and time-bounded. Each pass resumes after the last row examined, including rows
that only a newer version can read. Unknown liveness, errors and timeouts keep asks pending
with bounded exponential backoff. Neither sweep compares an ask's age or a
reply deadline. No answer leg expires.

## Request bodies

For permission asks, `params` is a closed object with `kind`, optional
`require_presence`, `no_answer`, `applies_to` and `words`, and the following fields,
not a nested body. Unknown keys (including `parent`, `scope`, requester identity and expiry)
refuse `elicitation_invalid_request`. The entire framed request retains v1's
1,310,720-byte limit; no field is truncated. A session with 500 open permission
requests gets `elicitation_too_many_open` for another one (0.76.0).

| `tool_permission` field | Rule |
|---|---|
| `call_key` | Required nonblank string; persistent idempotency key. |
| `tool` | Required nonblank string, at most 64 Unicode characters. |
| `operation` | Required `read`, `write` or `exec`. |
| `paths` | Required array of at most 16 [absolute paths](#absolute-paths-0760). For `exec` exactly one: the folder in which the command runs. The card shows it as "Folder", and a person needs it to judge the command. Approvals doesn't check the number: `read` and `write` without a path are shown as a request that didn't say which file. |
| `command` | Required for `exec`, forbidden otherwise; nonblank, at most 600 characters. |
| `reason` | Required nonblank single line, at most 160 characters; no CR, LF or NUL. |
| `args_hash`, `pattern` | Required nonblank strings. AFT owns hash and pattern semantics. With `scopes`, `pattern` must be one of them, letter for letter. Otherwise it is opaque to Cingulate. |
| `schema_pin` | Optional nonblank string; opaque. |
| `head_policy` | Required on workers only: `allow` or `not_held`. AFT attests whether the head holds a covering permission. |
| `scopes` | (0.98.0) With capability `folder-choice/v1`: 2 to 8 absolute folder trees for `read` or `write` with at least one path and a stamped main agent (`head` with an agent id). |
| `suggested_is` | (0.98.0) Optional `project` or `folder`, only with `scopes`; describes `pattern`. |

Only send `scopes` or `suggested_is` if Approvals declares `folder-choice/v1`.
File `scopes` from narrowest to widest. Each must be an absolute folder followed
by `/**` (`\**` for a canonical Windows drive or share path). Use literal folder
parts, no `.` or `..`, empty components or other glob syntax. Each folder must
be strictly inside the next by whole path parts. Windows comparison ignores
case, and drive and share roots are kept separate. The requester chooses the
folders and does not offer a system folder, a volume, home or a folder above
home. Approvals refuses roots, and refuses home or any folder containing it
when this computer's home is known, so a person cannot let a Fonso into their
whole home folder. A broken folder-choice field is `invalid_params`, with the
field path, e.g. `{"field":"scopes[1]"}`. Commands, workers and quick sessions
can't file `scopes`: such a filing is refused, so leave the member out there.

A person's options are `allow_once` (effect `grant`) and `deny` (effect
`decline`, default). `allow_scope` (effect `grant`) is also offered except in
quick sessions and, since 0.90.0, for commands or requests with no paths.
An `allow_scope` answer to one of these cards returns `elicitation_choice_not_offered`,
even if the card was filed before the update.

The head's options are unchanged. A head can deny or `escalate`. It can also
answer `allow_once` or `allow_scope` when it holds a covering permission and the
card does not require the person to verify their presence. Unavailable answers
are omitted.

`macos_permission` has required string `folder` (an
[absolute path](#absolute-paths-0760)), `program`
(nonblank), and `steps` (nonblank instructions for System Settings). It refuses
`access_macos_only` outside macOS. It is informational: empty options, no default,
no core park notice, no awaiting call (`consent.await` refuses `access_informational`).
One open card per `(folder, program)` across AFT sessions; a repeat returns the
open id, and the repeating session becomes the card's `asker` (0.76.0), so the
card stays when an earlier session ends, even if its liveness check is still in flight.
AFT withdraws it when the folder becomes readable. After withdrawal a
new request can create a new card.

With `card-words/v1`, a permission filing's optional `words` describes its own
nonempty `reason` (tool permission) or `steps` (macOS permission), and `no_answer`
when present. Include exactly those entries, in the [usual text forms](#the-facts-of-a-cards-texts-0890).
For example, `"words": {"reason": {"code": "read_inventory"}}` describes a tool
permission's reason with a phrase from the filing module. Missing or extra
entries are refused with `elicitation_invalid_request` (`words_incomplete`).
Words don't change which card a replay finds. A replay can supply missing words
only if their English still matches; it never replaces words already saved.

Success remains exactly `{elicitation_id: string}`, with an `acc_` id. For tool
asks, `(raising principal, call_key)` returns the original ask, even if settled
or request content changed, across AFT and Cingulate restarts. The original
fields and identity never change, apart from filling in missing `words`. From 0.70.0, Approvals replaces hidden
characters in the `prompt` and `facts` it composes for operator and phone
cards with U+FFFD (see [Hidden characters in card text](#hidden-characters-in-card-text-0700)),
while stored request fields such as `command`, `paths` and `reason` stay as filed.
A replay must still be an admitted scoped AFT
request; a settled replay does not require its original head to remain live.
If the question has `scopes`, a replay must match `pattern`, `scopes` and
`suggested_is`; a mismatch is `invalid_params` and does not change the question.
A question without them keeps its one folder, even if a replay files `scopes`. That
happens when Approvals was updated while it was open. Its answer has no
`granted_pattern`, so a lasting yes allows only that call.
Approvals stores these new fields outside the strict request object, so older
versions can still read the request and offer only `pattern`.

### Absolute paths (0.76.0)

A path is written as the computer that files it writes it. Approvals looks only
at its form, never at the system that Approvals or the reading app runs on, and
stores it unchanged. Apps get it with
[hidden characters](#hidden-characters-in-card-text-0700) replaced. No form takes NUL. Before 0.76.0 only the
first form was accepted.

| Form | Accepted | Refused |
|---|---|---|
| macOS, Linux | Everything that starts with `/`, for example `/home/zoe/report.txt`. | |
| Windows drive | One capital letter, `:\` and parts separated by `\`, for example `C:\Users\zoe\report.txt`; also a whole drive, `C:\`. | A lowercase letter; `C:`; `C:report.txt`; a second colon. |
| Windows network share | `\\server\share` and parts after it, for example `\\server\share\folder\a.txt`. | An empty or missing server or share; a colon; device paths (`\\.\…`, `\\?\…`). |
| Both Windows forms | | `/`; a part that is empty, `.` or `..`; a `\` at the end, except in `C:\`. |

Every other path is relative and is refused with `elicitation_invalid_request`.
See the [samples](../../test-vectors/windows-paths-v1/README.md).

## Records, await and withdrawal

Requester get uses `elicitation_id` (permission asks also accept `elicitationId`).
The record is flattened: request fields, `elicitation_id`, `created_at_ms`,
`state`, `requester_label`, stamped `asker: {scope_ref, scope_epoch, agent_id?}`,
worker-only `head` of the same shape, fixed `options`, and `default: "deny"`
on tool asks. It omits all expiry fields. Pending records may have
`block_until_ms` for active waits. Escalated records carry `escalation_note`.
Settled records add `outcome`, `answered_by: "head" | "user"`, `answered_at_ms`
and optional `note`. Refusals have no `answered_by` and have their `access_*`
`outcome` and `code`. Explicit `deny` has outcome `deny`, code `access_declined`.

States are `pending:head`, `pending:user`, `settled`,
`refused:access_head_gone`, `refused:access_asker_gone`, or
`refused:access_withdrawn`. An answer never changes
the recorded asker scope. A user's `allow_scope` on an escalated ask applies to
the worker, not its head. Cingulate stores no grants and performs no operation.

On a question filed with `scopes`, any lasting answer still has outcome
`allow_scope`. Its `granted_pattern` is the exact filed pattern for the folder
the person chose, even when they chose the suggested one. It accompanies the
outcome on requester get, await and withdraw replies, and in `fields` of the
settled notice. Save only `granted_pattern`, never substitute the suggested
`pattern`. If `scopes` was filed but an `allow_scope` outcome has no
`granted_pattern` (for example after going back to an older Approvals), do not
save a permission: allow only this call. No other outcome gains permission.

Get/await require the raising **principal**, not a mutable transport session.
Another principal refuses `elicitation_not_owner`; an unknown id refuses
`elicitation_not_found`. Records and audit survive indefinitely for recovery.
`consent.await` accepts the id plus v1 `timeout_ms` (0–120,000 after capping),
returns the current requester record when settled or at the caller's wait bound,
is read-only and can be repeated. A returned pending state grants nothing.
Cancelling/dropping a wait removes its transient registration and changes no row.

`consent.withdraw` accepts the id from the raising principal, or, for `tool_permission`
asks only, from `reserved:prefrontal` when the recorded asker scope is owned by
`reserved:prefrontal`. Cingulate checks only that ownership; it cannot see worker
runs. Prefrontal Core withdraws only once a worker run is terminal (delivered, failed
or cancelled), never while the worker is parked waiting on the ask. It moves any
pending state to `refused:access_withdrawn`; a terminal record is returned
unchanged. Withdrawal, answer and head loss are serialized store transactions.

## Core relays and first-answer-wins

Core answers from `reserved:prefrontal` using
`{elicitation_id, answer, note?, answered_by: {agent_id, scope_ref, scope_epoch}}`.
`answered_by` is closed and must exactly match the worker's stamped parent ref
and epoch and its daemon-described agent. Normally only `pending:head` tool asks
accept a relay. `allow_once` and `allow_scope` require `head_policy: "allow"`; `deny` and
`escalate` do not. A refused relay records an attempt but leaves the ask pending.
An optional note is one line, at most 160 characters. `escalate` changes the leg
to `pending:user`, recording the note and newly offered user surface.

While an escalated `tool_permission` ask remains `pending:user`, the head recorded
in its accepted escalation attempt may relay `deny`, with the existing optional
one-line, 160-character note. All three `answered_by` identity fields must match
that escalator exactly; a different head gets `access_wrong_head`, and a record
without a recorded escalator gets `access_wrong_leg`. Head grants and repeated
escalation still get `access_wrong_leg`. This deny settles exactly like a user
deny (`settled`, outcome `deny`, code `access_declined`, usual `settled` notice),
but keeps `answered_by: "head"` and the ordered head escalation/denial attempts in
the audit. It wakes awaiters and removes the phone card. The first user answer or
head deny to settle wins in the same store transaction; the loser gets `conflict`.
Generic consent and macOS cards do not gain a head-answer path.

The user answers only in `pending:user`, through a daemon-recognized
`operator_app` route or the [paired phone or desktop operator route](consent-phone-v2.md#identity-and-visibility).
No body field can enable these rules. The immediate store
transaction reads the leg, validates authority/options, records the attempt and
compares/sets the new state. The first settlement wins. A later answer, including
the same answer, returns `{ok:false, code:"conflict", elicitation:Record}` with
the committed outcome. Accepted answers return `{ok:true, alreadyAnswered:false,
elicitation:Record}`. Wrong legs use `access_wrong_leg`, wrong parents use
`access_wrong_head`, and an unheld head grant uses `access_head_not_held` in that
same `ok:false` form. Invalid options use `elicitation_invalid_choice`.

## Notices and audit

### Person-facing elicitation cards (`el_`)

Phone-answerable cards with a daemon-stamped asker scope queue an `escalated`
notice in their filing transaction, regardless of the filing module.
The card's subject label supplies the agent name (or resolved fallback), plus
`in project <name>` when the daemon stamp identifies a project. Core shows this text
as it is, so it is never the bare id of a caller (0.76.0): a quick session has no
agent, and its notices say `Quick session`; a card without an agent has the name
that apps read as `requesterName`, for example `Credential Vault`, also where the
card's label is `reserved:claustrum` or `operator decision`. The text is truncated
to at most 200 Unicode characters, including a trailing `…` when shortened.

The exact stored JSON has this stable key order (optional keys are omitted):

```json
{"elicitation_id":"el_1","purpose":"escalated","asker":{"scope_epoch":3,"scope_ref":"worker"},"head":{"scope_epoch":7,"scope_ref":"head"},"fields":{"card_kind":"secret_use","subject":"ALF in project Example","expires_at_ms":1700000600000,"phone_only":true,"via_worker":true}}
{"elicitation_id":"el_1","purpose":"settled","asker":{"scope_epoch":3,"scope_ref":"worker"},"head":{"scope_epoch":7,"scope_ref":"head"},"fields":{"outcome":"answered"}}
{"elicitation_id":"el_1","purpose":"withdrawn","asker":{"scope_epoch":3,"scope_ref":"worker"},"head":{"scope_epoch":7,"scope_ref":"head"}}
```

A person card filed without a daemon-stamped session scope (an install card core
files itself, or a local app's card) queues the same notices with `asker` and
`head` omitted, so the person is still told; core pushes it with no agent label:

```json
{"elicitation_id":"el_1","purpose":"escalated","fields":{"card_kind":"consent","subject":"an unverified local process","expires_at_ms":1700000600000,"phone_only":false}}
{"elicitation_id":"el_1","purpose":"settled","fields":{"outcome":"answered"}}
```

Core must accept a missing `asker` on these `el_` notices before a Cingulate
that sends them is deployed.

- `asker`, when present, and optional `head` come only from daemon-attested
  owner scopes. A
  worker's `head` requires a same-owner parent with daemon-confirmed `Linked`
  state; otherwise attribution stays with its asker. Older cards without a saved
  parent omit `head`; no body-supplied session is used.
- `escalated.fields` contains `card_kind`, `subject`, optional `expires_at_ms`,
  `phone_only`, and optional `via_worker`, in that order. Readers must ignore
  members they do not know. `via_worker` is present only when true, indicating
  that a worker asked for the card. `card_kind` is `secret_use` for secret use,
  `sandbox_escape` for one command
  outside a sandbox, `config_plan` for configuration plans, `flow_install` for
  installs (including those carrying secrets), and `consent` for every other kind:
  consent, package, flow-decision, permission (`grant`), vault access and recovery
  passkey cards. Every kind queues these notices; before 0.76.0 the last three
  queued none, and a start queues the missing ones for cards that still wait.
  Cards with no expiry omit `expires_at_ms`.
- `phone_only` is always there. `false` means that the notice goes to the app on this
  computer first, and to the phones if nobody answers there. `true` means that a person
  can't allow the card on this computer, so the phones ring at once. Since 0.95.0 it's
  `true` only for a card about a command, a saved secret or the settings that Alfonso on
  this computer can't show or can only decline, by the `clientFeatures` that it named when
  it last read the open cards, or if it has never read any. Up to 0.94.0 it was `true` for
  every such card. A recovery-key transfer has its own rule: `true` if it isn't for this
  computer. The place is chosen when the notice is written and doesn't change who may answer.
- `settled.fields` contains only `outcome`: `answered` or `expired`. Withdrawal
  has no `fields` key. No notice contains requester titles, prompts, scope text,
  statements, vault bytes or choice details.
- Settlement supersedes any pending `escalated` row in the same transaction,
  including expiry sweeps. Startup backfills still-pending cards with
  `INSERT OR IGNORE` on `(elicitation_id, purpose)`; a delivered or superseded
  notice is never replaced. This uses the existing shared `access_notices`
  outbox and delivery loop, without a schema migration.
  An already-backfilled startup reads first and opens no backfill write transaction.

### Permission asks (`acc_`)

A transaction enqueues each notice uniquely on `(elicitation_id, purpose)`.
Cingulate calls core's `session.notice` as `reserved:cingulate`, with the exact
[design wire](../designs/tool-permission-asks.md#the-sessionnotice-wire):
`elicitation_id`, `purpose`, `asker: {scope_ref,scope_epoch}`, worker-only `head`
of the same shape, and typed `fields`. Purposes are `head_ask`, `user_ask`,
`escalated`, `settled`, `withdrawn`. There is no phone push in the head leg.
Settlements withdraw previously offered user surfaces and wake awaiters after
commit. Superseded undelivered opening notices cannot later re-park a settled ask.

Notice delivery is off the state-machine request path and off the maintenance tick;
one pass runs at a time. When nobody answers a notice (core isn't installed, is
stopped or starting, or doesn't reply in time), the pass ends and all notices wait
together, with capped exponential backoff (250 ms to 60 s). When core answers a
notice with an error other than the refusals below, only that notice waits, with the
same backoff, and the pass goes on. Both retry from the durable outbox. A notice that
tells of a closed card or request (`settled`, `withdrawn`, `consent_answered`) is
given up when it couldn't be delivered within 24 hours of the closing. A notice of an
open one has no such limit. A waiting notice uses the card's latest deadline. If the
deadline changes during delivery, the new notice still waits for delivery.
A notice that is finished keeps its row without its text, and the row goes 30 days
after its card or permission request was closed. The permission request itself stays.
This scheduling is not an ask deadline or timed settlement. `unknown_session`
or `session_not_live` on `head_ask` settles `access_head_gone`; on `settled` it
records `unclaimed`. On other purposes it records refusal only. None retry.
`unauthorized_caller` and `invalid_params` are logged defects and never retry.

The durable audit retains original request, requester principal, stamped asker
and head identity, scope kind and harness, creation time, every offered surface
and its answers/time, every answer attempt including losers and malformed
attempts (surface, principal, time, answer, note, relayed identity, result),
escalation note, final state and settlement time. Outbox rows retain delivery
status, attempt count and last refusal. A late answer never overwrites an earlier
outcome or its note. Standing grants remain entirely AFT's responsibility.

A desktop attempt adds optional `via: "operator_app"` provenance to that audit,
including malformed or losing attempts. Its authorization leg remains
`surface: "user"`, and an accepted desktop answer still settles with
`answered_by: "user"`. Phone, head and development-local attempts omit `via`;
older persisted attempts also omit it. The
[permission samples](../../test-vectors/tool-permission-v1.1/README.md) include a
desktop attempt read from the durable audit.

## Late answers on generic consent cards

This detached-call definition does not authorize answers after a deadline.
`secret_use` is refused after its earliest statement expiry, for both allow and
decline.

A requester that raises a generic `consent` card while holding an agent's tool
call usually waits on `consent.await` and returns the answer in that call. When
it stops holding the call and returns "still waiting" to the agent instead, any
later answer has to reach the agent through core. An answer that arrives while
the requester still holds the call must not reach the agent a second time.
The requester marks the moment it stops holding the call with `consent.detach`,
and only settlements after that mark produce a notice.

A call that its caller parks and resumes by itself is still held. This is the
case for a tool call inside a code program: the requester answers that the call
waits for a person, the program waits, and the call runs again once the card is
answered. The requester does not call `consent.detach` then, because the program
gets the result itself. It calls `consent.detach` only when the parked call can
no longer run while the card is still open: the call was cancelled, it timed out
or its program ended.

### `consent.detach {id}`

(0.87.0) Also takes [`session_ended: true`](#the-same-question-from-another-session-0870).

Admitted only from the principal that raised the card, and only for kind
`consent` or for [cards about a saved secret](#cards-about-a-saved-secret-0780). Other kinds refuse `elicitation_requester_refused`; an unknown id or a
card raised by another principal answers with the existing not-found and owner
refusals.

- **Pending card:** detach commits, and the reply is the card record with
  `detached: true`.
- **Already settled card:** detach changes nothing and returns the settled
  record, with the signed permissions as in `consent.get` (0.78.0). The requester then returns that answer in the held call, and no notice
  is ever sent for the card.
- **Repeated detach:** always returns the card's current record: still pending
  with `detached: true`, or settled if it settled in between. It never undoes
  the first detach.

Detach and settlement are ordered in one store transaction, so exactly one of
"settled while held" and "settled after detach" applies to every card. A
requester calls detach exactly when it stops holding the call, and must handle
the settled-record reply.

Only the `consent.detach` reply carries `detached`. Every other requester read,
the core outcomes feed and phone reads never do. A dedup refresh that keeps the
card in place clears the detach mark, because the requester is holding a new
call.

### The `consent_answered` notice

When a detached card settles, Cingulate sends core `session.notice` with
purpose `consent_answered`. It is addressed to the agent session whose scope
the subconscious daemon stamped on the route the requester used for
`consent.request`. The body follows the `session.notice` wire described in
"Notices and audit" above (`elicitation_id`, `purpose`, `asker`, `fields`).
The `head` member, which only worker asks carry, is absent:

```json
{
  "elicitation_id": "el_0000000000000042",
  "purpose": "consent_answered",
  "asker": {"scope_ref": "sc_head_alf", "scope_epoch": 3},
  "fields": {
    "requester": "cerebellum",
    "asked": "Allow app access: TextEdit",
    "outcome": "answered",
    "choice_id": "allow_30m",
    "choice_label": "Allow for 30 minutes",
    "settled_at_ms": 1792000000000
  }
}
```

| `fields` key | Type and limit |
|---|---|
| `requester` | Module id of the raising principal, without the `reserved:` prefix: 1–64 ASCII characters. |
| `asked` (0.86.0) | One line of up to 120 characters that says what was asked, so that a session with several open cards can tell them apart: the card's title with its target's label, or for a saved secret `Use "github-token" for api.github.com`. Text from a module, so quote it. Missing if the card can't be read any more. |
| `outcome` | `answered` \| `expired` \| `withdrawn`. |
| `withdrawn_reason` (0.87.0) | Why the card ended without an answer, if `outcome` is `withdrawn` and a reason is known. `preview_unavailable`: Approvals restarted and no longer has the text of the [temporary preview](#restart-withdrawal), so nobody took the request back and asking again makes sense. `access_added`: the person gave more access through the card's [sign-in button](#sign-in-button-0740). |
| `choice_id` | The chosen option's `id`, 1–64 characters. Present only when `outcome` is `answered`. |
| `choice_label` | The chosen option's `label`, 1–200 characters, as the operator saw it. Present only when `outcome` is `answered`. Core escapes it before showing it to the agent. |
| `settled_at_ms` | Unsigned integer, Unix milliseconds. |

Apart from `asked`, the notice never carries content of the card: no
`requester_ref`, prompt, facts or request body. A card that was never detached never produces this notice. Core
deduplicates on `(elicitation_id, purpose)` and wakes the agent with the
notice; that handling is core's change, made alongside this one. A card that was closed with
[`person_stopped`](#when-the-person-stops-the-fonso-01000) produces none either. Delivery,
retry and refusal handling are those of the other notices above:
`unknown_session` or `session_not_live` records the settlement as `unclaimed`
and never blocks it.

The target bytes are pinned in
[`test-vectors/consent-late-answer-v1/`](../../test-vectors/consent-late-answer-v1/README.md).
Cingulate's implementation must produce them byte for byte, and core decodes
them.

### When the person stops the Fonso (0.100.0)

When a person stops a Fonso, close its open cards. Nobody waits for the answer any more,
and a later yes would allow something that the person has just stopped. If
`capabilities.provides` contains `withdraw-person-stopped/v1`, say why:

```json
{"method": "consent.withdraw", "params": {"elicitation_id": "el_42", "reason": "person_stopped"}}
```

- It works for every card and permission ask that you may withdraw. A pending one becomes
  `withdrawn` (an ask `refused:access_withdrawn`). Your reads carry
  `withdrawn_reason: "person_stopped"`, and the apps read `withdrawnReason`, so that they can
  say "You stopped this."
- A card that is already settled comes back unchanged, and a card past its deadline expires
  without a reason.
- **After `consent.detach`, no `consent_answered` notice goes to the chat.** That notice wakes
  the Fonso, which would start again what the person has stopped. A withdrawal without this
  reason still sends it.
- Leave the card open while another call waits for the same one. Only you know that.

**Without the capability, leave `reason` out.** Earlier versions refuse the word with
`elicitation_invalid_request`, and the card stays open. See the
[samples](../../test-vectors/consent-person-stopped-v1/README.md).

### The same question from another session (0.87.0)

A program that a Fonso runs is a session of its own. When it ends while its card is open,
you detach the card, and the person can still answer. If the Fonso then runs another
program that asks the same, a second card would open next to the first.

If `capabilities.provides` contains `consent-take-over/v1`, file it as usual with the same
`dedup_key`. Approvals gives you the open card, now under the new session, if

- your module filed it for the same Fonso (or for the same Fonso's worker) in the same
  project,
- the content is the same, by the rules of a refresh,
- you detached it with `session_ended: true`, and its time hasn't run out.

The card keeps its id, so nothing moves under the person's finger. The new filing's
deadline counts. The answer goes to the new session, and no `consent_answered` notice goes
to the old one, which can't read the card any more (`elicitation_not_owner`).

If the first session still waits, or the content differs, you get a new card. This holds
for `kind: "consent"` only.

`consent.detach {"elicitation_id": …, "session_ended": true}` says that the session is
over, so that nobody waits for a late notice either. Leave the member out when a Fonso's
chat goes on without the answer: it hears of the answer later, and its card stays its own.
Any value but `true` is refused with `elicitation_invalid_request`. A repeated detach can
add the member.

### Cards about a saved secret (0.78.0)

**(0.84.0)** While permissions count only on their own computer, the module that needs
the secret files the `secret_use` card itself, on the route of the chat that asked. When
`catalog.list` advertises `consent-detach-secret-use/v1`, it calls `consent.detach` with
the rules above as soon as the agent's call ends without an answer, for example because a
command gave up. The `consent_answered` notice goes to the chat on that route, and
`requester` is the module's id. Without it, a person allows the key and the agent never
hears of it. An earlier Approvals refuses the call with `elicitation_requester_refused`.

**(0.87.0)** If the agent asks again while the vault's request is still open, file the same
statements again. You get the open card, and with it the detach mark goes, because a call
waits for it again. After an answer you get the answered card. After your own
`consent.withdraw` you get a new card. Before, the withdrawn one came back until the
request ended, so the key was refused each time, and a card that you had detached stayed
detached.

Once permissions count on all computers, the vault (`reserved:claustrum`) files the cards
for saved secrets itself, on a route that belongs to no chat. Its signed statement names
the chat that asked. When
`catalog.list` advertises `consent-detach-vault/v1`, the vault may call
`consent.detach` for these cards, too, with the rules above:

- **`secret_use`** cards, unless their statements name different chats.
- **`grant`** cards with `local_statement_b64url`.

The `consent_answered` notice then goes to the `scope` of the statement (`ref` and
`epoch`): the Fonso's chat, or the worker whose call needed the secret. `requester` is
`claustrum`. A card without a statement, such as a permission for a bot, refuses
`elicitation_requester_refused`.
See the [recorded samples](../../test-vectors/vault-late-answers-v1/README.md).

## Sandbox-escape requester (0.28.0)

Cingulate advertises `sandbox-escape-approval/v1`. Only `reserved:aft` may file
`kind: "sandbox_escape"`, on a route with a daemon-stamped agent scope. A missing
scope or agent, or another filer, refuses `elicitation_requester_refused`. The
agent comes from the route stamp. A worker's card names its stamped head agent,
marks `subject.via_worker: true` and goes straight to the person; the head cannot
answer it. Only an [approving device](consent-phone-v2.md#sandbox-escape-approvals-0280)
may answer. A paired phone needs a verified production app connection to approve
`run_once`. A paired Alfonso Desktop needs `operator.confirm` on its answering
route for `run_once`, even without `require_presence`. If the daemon does not
confirm, Cingulate returns `elicitation_presence_required` and does not settle
the card. A decline does not prompt. Simulators cannot approve. An agent or an
unsigned surface cannot approve, except for the unchanged development-only
local operator path.

The `consent.request` params are a closed object containing `kind`,
`sandbox_escape`, and optional `require_presence`. The nested object is also closed and contains all of the
fields below that aren't optional. Unknown keys (including subject identity, card wording or options)
and invalid fields refuse `elicitation_invalid_request`.

| `sandbox_escape` field | Rule |
|---|---|
| `call_key` | Nonblank string. A valid repeat from the same stamped owner returns the original `elicitation_id` unchanged, even after settlement or restart. It does not refresh the deadline or replace the recorded fields. |
| `command` | Nonblank string, at most 2,000 Unicode scalar values. Line feeds and tabs are allowed. Other Unicode control characters and bidi formatting characters (U+061C, U+200E–U+200F, U+202A–U+202E, U+2066–U+2069) are refused. |
| `cwd` | Folder, an [absolute path](#absolute-paths-0760). |
| `shell` | [Absolute path](#absolute-paths-0760) to the shell program. |
| `escapes_level` | `credentials`, `standard` or `strict`. |
| `background` | Boolean. |
| `reason` | One line of text, at most 160 Unicode scalar values. |
| `expires_in_ms` | Integer from 1 to 600,000 inclusive. |
| `partly_read` (0.88.0) | Optional boolean. `true` says that the filer couldn't read every part of the command. Apps then show the fixed [note](consent-card-text-v1.md#sandbox-escape-card-text-0280) under it. Send it only if `capabilities.provides` contains `sandbox-escape-partly-read/v1`; an older version refuses the filing for the unknown key. `true` together with `always_programs` is refused, because that list would lack the programs in the part that nobody could read. |
| `command_note` (0.94.0) | Optional `{"text": "…", "words"?: {…}}`: one sentence or two of your own that the person should read about the command, for example “Only this program runs outside the sandbox.” `text` is one line of 1 to 500 Unicode scalar values without hidden characters. `words` are its facts, in [one of the text forms](#the-facts-of-a-cards-texts-0890); without them the apps show the whole card in English. Apps show the note directly under the command. Never put such a sentence into `reason`, which they show as the Fonso's words. Send it only if `capabilities.provides` contains `sandbox-escape-command-note/v1`. Not together with `partly_read: true`. |

The requester record preserves the exact fields under `sandbox_escape` and
reports the deadline in `expires_at_ms`. The answers are `run_once` (effect
`grant`) and `decline` (effect `decline`); “Don't run” (`decline`) is the default.
No answer by the deadline (at most ten minutes), decline, or withdrawal all
mean no run. The card records those outcomes separately; expiry and withdrawal
have no `answered_choice_id`.

`run_once` covers one run of exactly the recorded command, folder and shell.
Any change to those fields requires a new card with a fresh `call_key`. AFT runs
the command from its own record of the request, never from text read back from
the card. AFT does not file this card for commands carrying secret placeholders
or running on a build server; those use separate approval paths. After approval,
AFT records whether the command ran with `consent.report_execution`.

Examples and refusals are in
[`sandbox-escape-v1`](../../test-vectors/sandbox-escape-v1/README.md), with
[desktop confirmation samples](../../test-vectors/sandbox-escape-desktop-v1/README.md)
recorded separately.

### Local Desktop sandbox-escape answers (0.51.0)

Since 0.30.0, the Alfonso desktop app may answer on an unscoped, non-federated
`direct` route the daemon stamped `operator_app: alfonso-desktop`. When the
serving module advertises `sandbox-escape-card-presence/v1` in
`capabilities.provides`, `run_once` and `always_programs` need "Verify it's
you" only if the stored card was filed with `require_presence: true`.
Cingulate reads the flag from the
stored card at answer time. Repeating the `call_key` returns the original card
unchanged. Older services without this capability prompt for every local
Desktop approval, regardless of the flag.

Cingulate asks the daemon to confirm on that Desktop route with a fixed
summary, “Run the command shown in Alfonso once, outside the sandbox” for
`run_once`. The prompt never includes command text or other requester-supplied
content. A failed or refused check returns
`elicitation_sandbox_escape_approval_required` and leaves the live card pending,
so the operator may try again. A settled local Desktop answer records
`answered_surface: "operator_app"`. A Desktop `decline` does not prompt, and
phone approvals do not use this computer's "Verify it's you". Desktop callers should allow
at least 300 seconds for the answer RPC; confirmation can wait up to 290 seconds.

### Worker attribution (0.44.0)

Requester readbacks of a worker's sandbox-escape card can include
`subject.worker_title`. Cingulate looks up the daemon-stamped worker scope in
Agent Coordination; the filer cannot supply the title. Cingulate strips control
and bidi formatting characters, trims whitespace and caps the title at 120
Unicode scalar values, including the final `…` when shortened. If no usable title
is available within two seconds, the card is filed without the field. The title
does not change the stamped head agent, ownership or approval rules. Operator
reads use `subject.workerTitle`.

### Always allow these programs (0.43.0)

Cingulate advertises `sandbox-escape-always/v1` in `catalog.list`. File the
optional `sandbox_escape.always_programs` object only when that capability is
present. An older Cingulate refuses the unknown member with
`elicitation_invalid_request`. The object takes no other members:

| `always_programs` field | Rule |
|---|---|
| `project_root` | Folder, an [absolute path](#absolute-paths-0760). The project's canonical root. |
| `programs` | 1–32 distinct executables, each an [absolute path](#absolute-paths-0760) of at most 1,024 bytes. Supply them sorted. |
| `worktrees` | Optional. 1–32 distinct folders, each an [absolute path](#absolute-paths-0760) other than `project_root`; for Windows paths, one that differs only in case is the same. The repository's other registered worktrees. |

Invalid fields refuse `elicitation_invalid_request`. Cingulate preserves the
object and its paths unchanged. AFT files it only when every program resolves
to a fixed executable path and none is a dispatcher (a program whose job is to
run other commands). Cingulate checks only the shape. Without the object, the
card is unchanged.

The additional choice `always_programs` (effect `grant`) follows the
[same approval rules as `run_once`](consent-phone-v2.md#always-allow-these-programs-0430)
and also covers one run of the recorded command. `decline` stays the default.
Its label is "Always allow these programs for this project"; an app can get a
[clearer one](consent-phone-v2.md#always-allow-these-programs-0430) since 0.90.0.
When `worktrees` is present, the operator must send `includeWorktrees` as a
boolean with this choice; otherwise the field is forbidden. `consent.get`,
`consent.await` and `consent.answers` return `answered_choice_id: "always_programs"`
and `include_worktrees` when present. AFT records execution with
`consent.report_execution`. Cingulate stores no grant. AFT saves and enforces the
grant from the answer, lists it in `permissions.list` with `card_ref`, and
revokes it under `grant-revoke/v1`.

## Vault secret-use requester (0.12.0)

Cingulate advertises `secret-use-approval/v1`. Only `reserved:aft` and
`reserved:cerebellum` routes with a daemon-attested scope stamp may file
`kind: "secret_use"`; all other requesters or unstamped routes refuse
`elicitation_requester_refused`. No requester or subject identity is supplied in
the body. The closed filing body is shown below without optional `require_presence`:

```json
{"kind":"secret_use","secret_use":{"items":[{"request_id":"01HF7YAT000000000000000001","statement_b64url":"<vault statement>"}]}}
```

There are 1–16 items. No title, prompt, labels, options or expiry override is
accepted. Cingulate supplies a fixed title and prompt and
allow/decline options, default `decline`, `on_expiry: "deny"`. The phone renders
access details from statements, with the subject resolved from the route stamp.
Notification pointers contain no secret name, host or agent id.

Each statement is strict unpadded base64url (nonzero trailing bits refused),
decoding to RFC 8785 canonical JSON, byte-identical to its re-encoding. Its
closed key set is `{v, request_id, member_id, scope, agent_id, coverage, secret,
use, durations, request_expires_at_ms}` with `v: "ck-secret-use-statement/v1"`.
Nested closed shapes are `scope: {owner, kind, ref, epoch}`,
`secret: {name, kind, incarnation}`, and `use: {host, path_prefix, location}` for
API keys or `{origin}` for logins, as defined by Claustrum's Agent secrets
contract. Integers are nonnegative and at most 2^53 − 1; floats are refused.
Each canonical 26-character uppercase ULID `request_id` must equal its item's.
`agent_id` equals the stamp's `attributes.agent_id`, including null, except on a
worker route, where it may be null or equal the stamped `on_behalf_of_agent`.
Every item shares one agent and one member, and request ids never repeat.

(0.68.0) AFT- and Cerebellum-filed worker cards name the agent from the stamp's
`on_behalf_of_agent`, not the statement, and mark the subject as via a worker,
including the worker title when available. Without a stamped agent, a worker
card shows the requester's display name instead.

The card expires at the earliest statement `request_expires_at_ms`. Already
expired statements and answers at or after expiry refuse `elicitation_expired`.
Identical ordered items on the same owner return the existing card without
refreshing its deadline, including after an answer while requests remain live.
Any different filing that reuses a request id refuses
`elicitation_request_conflict`. Request-id reservations survive card retention;
an expired filing is refused even if identical to an older card.

(0.56.0) In fleet mode the issuing vault files every agent secret card with its
own computer's Cingulate from `reserved:claustrum`: head and worker cards,
local-only cards, and a local program's sudo `once`. That route needs no agent
scope and may file only fleet statements (`ck-secret-use-statement/v4` and
`ck-secret-local-use-statement/v2`); any other statement refuses
`elicitation_requester_refused` naming
`secret_use.items[<i>].statement_b64url`. The vault may add a top-level
`dedup_key`, and sends its request id: as for a grant card, a resend with the
same key while the card is pending returns that card, and a changed filing with
the same key withdraws the pending card and files the new one. The requester
and owner are the vault's route. Because that route carries no agent scope, the
card's subject is the statements' `agent_id`, resolved to the agent's display
name (or the id when unresolved), with `via_worker` and the worker title when
the statement's scope is a worker, so the card names the Fonso as an AFT-filed
card does. AFT and Cerebellum keep the closed `{kind, secret_use}` body above;
a `dedup_key` from them refuses `elicitation_invalid_request`. See the
[vault-filed samples](../../test-vectors/secret-use-fleet-statements-v1/README.md).

After the phone submits `secret.approve` to the vault using this elicitation id
as `card_ref`, it answers Cingulate with the exact `envelope_b64url`. The vault
verifies the signature, not Cingulate. Cingulate verifies the envelope binding
specified in the [phone contract](consent-phone-v2.md#vault-secret-use-approvals-0120).
A decline carries no envelope. For phone answers, requester get/await responses
and answer records expose `secret_use_answer`:

```json
{"decision":"allow","duration":"hour","items":[{"request_id":"01HF7YAT000000000000000001","decision":"allow"}],"envelope_sha256":"7bcd68a3ec5698ad9c9d11e0efa1d67ef7e7aa6ee18c56d963d5f6b18014f180"}
```

Items are recorded in card order; omitted envelope items are `decline`. A whole
decline records every item as declined and omits duration/hash. Repeating an
answer requires the same choice and binding, not merely another allow envelope;
a different binding returns the existing conflict record. The SHA-256 is over
the decoded envelope bytes and matches the vault's grant and audit
`payload_hash`. See the [pinned vault and served phone vectors](../../test-vectors/secret-use-approval-v1/README.md).

The [trusted Alfonso desktop](consent-phone-v2.md#desktop-vault-approvals-0320)
also calls the vault first for Allow. Cingulate records its choice with
`answered_surface: "operator_app"`, no `answered_device` and no `secret_use_answer`.

A requester reading `consent.await`, `consent.get` or `consent.answers` must read
that record as follows (the same choice-only rule applies to `flow_install`,
where the desktop's approval choice is the card's grant
option such as `approve`):

| What the requester record shows | What the requester must do |
|---|---|
| `answered_surface: "operator_app"`, no `answered_device`, no `secret_use_answer`, and an approving choice (`allow` on `secret_use`, `approve` on `flow_install`) | Ask the vault now; it holds the approval and decides. This is never "granted" by itself. |
| `answered_surface: "operator_app"`, no `answered_device`, no `secret_use_answer`, and `decline` | Stop. |
| `answered_device` and `secret_use_answer` (a phone answer) | Read `secret_use_answer` (`decision` and per-item `decision`); a whole decline records every item declined and means stop. |
| An answer from any other device without `secret_use_answer` on a secret card | Treat it as a fault, never a yes. |

Expiry gives `state: "expired"` with no choice and no `secret_use_answer` and is
never an allow. Handler-generated examples of all three requester reads after
desktop, phone and expired settlements, and after presence-checked desktop
answers, are in [desktop-answers-requester-v1](../../test-vectors/desktop-answers-requester-v1/README.md).

### A program with a saved password (0.97.0)

When a Fonso wants to run a listed program with a saved password, the vault
first checks that `catalog.list` advertises `secret-program-input/v1`. Then it
asks `consent.app_features` with
`{"features":["secret-use-approval","secret-use-envelope","secret-program-input"]}`.
File only if at least one app lacks none of these features. Other apps can
still decline. If no app can show the card, don't file and tell the Fonso why.

File a `secret_use` card as for sudo, not a `grant` or grant alternative. Use
`ck-secret-local-use-statement/v2` from the vault's own route in fleet mode;
version 1 uses the same scoped route as sudo. In both versions write
`program: "file"`, `use: "program_input"`, `durations: ["once"]` and an
`agent_api_key` secret. The password goes to the program's standard input.
Write only the program path, the resolved file if different, its lowercase
64-hex SHA-256 and the exact argument array in `run`. Keep the absolute paths,
byte and argument limits, and character rules of the
[app contract](consent-phone-v2.md#a-program-with-a-saved-password-0970),
and the same `purpose`, `expects` and `undoable` rules as sudo. Don't pass a
shell command, target, key, `asking_member_id` or the password itself in the statement.

The vault checks the file against the checksum recorded when the person listed
the program. If it changed, refuse `program_changed` without filing; the person
can confirm the new version separately. Don't change the password's website
destinations or lasting permissions when adding a program.

Give the request ten minutes. Use sudo's envelope, expiry, resending and
withdrawal rules, including the vault's `dedup_key`. An expired or withdrawn
card never grants a run. A signed `once` envelope has a 600,000 ms window;
as for sudo, the vault verifies the answer before giving the program the
password. See [handler samples](../../test-vectors/secret-program-input-v1/README.md).

## Vault access requester (0.29.0)

Only the vault's `reserved:claustrum` module route may file `vault_access`.
Cingulate advertises `vault-access-approval/v1`. The complete filing is:

```json
{"kind":"vault_access","vault_access":{"statement_b64url":"<vault statement>"}}
```

No requester or subject identity, title, prompt, labels, options or expiry
override can be supplied. The vault statement is strict unpadded base64url and
RFC 8785 canonical JSON, with the closed fields and grammar of Claustrum's
`ck-vault-access-statement/v1` in its wire contract §20a. This includes lowercase
hex IDs and digests, optional fields omitted rather than null, safe nonnegative
integer timestamps exactly one hour apart, enrollment-only names, bounded
plain-text display names, and only `read`/`list` grants with exact or category
selectors. Enrollment allows zero to four grants; grant has exactly one. Invalid
filings refuse `elicitation_invalid_request`; an invalid requester refuses
`elicitation_requester_refused`.

One pending card per owner and byte-identical statement returns the same
`elicitation_id`; the absolute `expires_at_ms` does not move on retry. Expired
filings refuse `elicitation_expired`. `consent.withdraw` closes an owned pending
card. `consent.answers` and `consent.ack` use the standard owner feed and cursors.
An answer carries `state: "answered"`, `answered_choice_id` and the original
`vault_access.statement_b64url`. The vault can match it by SHA-256 of the
decoded bytes without relying on the card id. An expired record retains the
body until retention prunes it. Afterward an unacknowledged tombstone carries
only `elicitation_id`, `state: "expired"` and `settled_at`. Claustrum matches it
by id. A decline refuses a live vault request; an allow is only a card
settlement and never applies the vault operation. See the
[app contract](consent-phone-v2.md#vault-access-approvals-0290) and
[upstream samples](../../test-vectors/vault-access-approval-vectors-v1/README.md).

## Vault recovery passkey requester (0.36.0)

Deploy readers before enabling filings. Only the local `reserved:claustrum`
module route may file this kind, and only when Cingulate advertises
`vault-recovery-passkey/v1`:

```json
{"kind":"vault_recovery_passkey","vault_recovery_passkey":{"statement_b64url":"<vault statement>"}}
```

The statement is unpadded base64url of RFC 8785 canonical JSON. The closed
object requires these members:

| Members | Validation |
|---|---|
| `v` | `ck-vault-recovery-passkey-statement/v1` |
| `request_id`, `recovery_key_id` | 32 lowercase hex characters each |
| `computer` | `fed-computer:` followed by 32 lowercase hex characters |
| `rp_id`, `kem` | `recovery.cortexkit.io`, `ML-KEM-768`, respectively |
| `prf_input_b64url`, `kem_public_b64url` | Unpadded base64url of 32 and 1,184 bytes, respectively |
| `issued_at_ms`, `expires_at_ms` | Safe nonnegative integers exactly 600,000 ms apart, with expiry after issuance |

Neither the filing nor the statement supplies requester or subject identity;
the daemon's stamp supplies both. The statement includes no computer display
name; a `computer_name` member is refused. No card words, options, or expiry
override can be supplied. An expired filing refuses `elicitation_expired`. Pending
filings by the same owner with the same statement digest (SHA-256 of the
canonical bytes) return the same `elicitation_id` and absolute deadline.

The vault reads only declines and expiries from the standard `consent.answers`
feed. Declines carry `state: "answered"`, `answered_choice_id: "decline"`, and
the original `vault_recovery_passkey.statement_b64url`. Expired records retain
the body until pruning, then unacknowledged expiries retain only the ID, state,
and settlement time. An Allow record alone does not make a recovery file.
See the [app contract](consent-phone-v2.md#vault-recovery-passkey-approvals-0360)
and the [synthetic samples](../../test-vectors/vault-recovery-passkey-synthetic-v1/README.md).

## Recovery key for another computer (0.95.0)

The vault on the giving computer checks for `vault-recovery-transfer/v1` and
`served-time/v1`, then calls `consent.app_features` with `features` containing
both `vault-recovery-transfer` and `served-time`. Set `devices` to 1–32 different
eligible phone route fingerprints, or omit it if none. Set `local_desktop` to
whether the giver's local Alfonso is eligible. Supplying either selector limits
the app rows to the named production phones and/or the local Alfonso. Explicit
`local_desktop: false` without phones returns no rows; omitting both selectors
keeps the existing unfiltered query. Replies don't expose the fingerprints.
Don't file unless at least one of the eligible apps has empty `lacks`.

Only `reserved:claustrum` on its own route, without a session or carried agent,
may file `consent.request` with this closed body:

```json
{
  "kind": "vault_recovery_transfer",
  "dedup_key": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
  "vault_recovery_transfer": {
    "statement_b64url": "<canonical statement, unpadded base64url>",
    "eligible_devices": ["631968a1641a33ad3b7d67095a32da5e"],
    "local_desktop": false
  }
}
```

The eligibility members are required: 0–32 strictly ascending unique 32-hex
lowercase phone route fingerprints and a boolean. At least one target is
required. The statement is `ck-vault-recovery-transfer-statement/v1` with exactly
`request_id`, `sender`, `receiver`, `fleet_id`, `recovery_key_id`,
`receive_key_sha256`, `request_sha256`, `issued_at_ms`, and `expires_at_ms` beside
`v`. Each party contains its authenticated `fed-computer:` fingerprint in
`computer`, its separate `machine_id`, and its cleaned, signed `name`. Both
machine IDs and both computer fingerprints must differ. The exact restrictions
and canonical examples are in
[`vault-recovery-transfer-statements-v1`](../../test-vectors/vault-recovery-transfer-statements-v1/README.md).

`dedup_key` must equal `request_id`. Use only the absolute end in the statement,
never `expires_in_ms`. A new filing refuses a passed end or an issue time more
than 120,000 ms ahead. Refiling returns the original ID, even after settlement;
changing the statement, devices or local flag refuses with `elicitation_request_conflict`.
This applies while the original is retained; ordinary retention and Delete History
take precedence. After a lost reply, `consent.get` with the `dedup_key` finds the card
too, with everything as it was filed; see the
[vault's samples](../../test-vectors/vault-recovery-transfer-owner-v1/README.md).

`consent.get`, `consent.await` and `consent.answers` on the vault's own route,
including `all_scopes` reads, carry the winning `envelope_b64url` and
`signature_b64url` unchanged. The daemon-stamped `answered_route` is
`{"kind":"local_desktop"}` or `{"kind":"phone","device":"<32 hex>","build":"production"}`.
A decline has `answered_route` but no envelope or signature. The vault verifies
the signature, route, proof of current eligible registration or pairing, live
request, statement, system check and deadline itself. No Approvals reply alone
authorizes release. Approvals never receives key material.

For a yes on the local route, Approvals checks only that `signature_b64url` has the form
of a signature: ASN.1 DER for P-256, not the raw 64 bytes, or 256 bytes for RSA. It
doesn't verify it, and it doesn't compare the envelope's `device_fingerprint` with the
keys that it knows. So after its own "Verify it's you", the vault can sign the yes with a
key that only the vault knows.

The opening notice to Agent Coordination names only Credential Vault in its
text, and carries the deadline, `fields.devices` (including an empty array), and
`fields.local_desktop` to route the notification. Older versions can ignore the routing
fields. The card is absent from `consent.outcomes`. If Approvals is downgraded
to 0.94.0, it cannot show or approve the card as an ordinary one; the old history
can reveal its entry, and the old watch, outcomes or expiry can expose an ID or
tombstone without the card's contents.

While the older version runs, its owner can't read or withdraw such a card either:
`consent.get` and `consent.withdraw` answer `elicitation_not_found`, `consent.await`
`elicitation_not_owner`, and `consent.answers` moves its `cursor` past an answered one
without naming it. The card and its answer are kept: after the update they're there
again, an unanswered one still open until its deadline. A read from the moved cursor
doesn't find the answer then; `consent.get` and `consent.await` by id do. So the owner
MUST NOT read these errors as an answer or an end before the statement's own deadline,
and repeats a withdrawal that failed.

## Grant cards (0.45.0)

`catalog.list` advertises `grant-card/v1`. The local `reserved:claustrum`,
`reserved:plexus`, and `reserved:cerebellum` module routes may file this kind:

```json
{"kind":"grant","grant":{"record_b64url":"<unsigned fleet-grant/v1 record>",
 "payload_b64url":"<grant-payload/v1>"},"expires_in_ms":600000}
```

The filing and `grant` object are closed. The only optional filing members are
`requester_ref`, `dedup_key`, and `expires_in_ms`. Do not send card text, options,
facts, a target, or requester or subject identity. Both byte strings use unpadded
base64url. Cingulate decodes the canonical record and checks the canonical
[payload](grant-payload-v1.md) against its grant ID, computers, digest and issue time.
When `catalog.list` also advertises `grant-payload-v2/v1`, the requester can use
[grant-payload/v2 (0.47.0)](grant-payload-v2.md) to file rows with action groups.
Wait for `grant-secrets/v1` in `catalog.list` before filing a version 2 payload
with an automation holder or secret subject (0.50.0). These cards need the
`grant-card-secrets` reader feature in addition to `grant-card`, and
`grant-card-groups` if any row contains groups. The record and payload `issuer`
are both `claustrum` for vault cards. The signed destination and, where required,
row-level `methods` describe the permitted use; the vault enforces them.
(0.78.0) A destination may name a [port or an IP address](grant-payload-v2.md#ports-and-ip-addresses-0780)
when `catalog.list` also advertises `secret-rule-port/v1`.
(0.70.0) The signed payload names a bot or a saved key only by its ID. When
`catalog.list` advertises `grant-subject-names/v1`, a card with one record or a
batch card may add `subject_names` to `grant`: a map from subject IDs of the
card's rows to names, for example `{"github_app:20418":"cedar-bot"}`. On a batch
card it covers all records. The names are unsigned and only for display. The
card shows them as `subject.name` with `name_source: "guard"`, and apps never
receive the map itself. A map that isn't one of strings, or an ID that no row
has, refuses `elicitation_invalid_request`. So does the name of a secret,
because the payload already carries it. A name that is empty, longer than 64
characters, or has control, format or separator characters is ignored, and the
card shows the ID. `consent.get` returns the `grant` as filed. (0.76.0) Names
don't count when a filing is repeated: the open card stays, takes over the names
of the new filing and keeps earlier ones that are missing in it. Before, other
names replaced the card.

The record's `deliver_until_ms` may be at most 7 days after its `issued_at_ms`.
Since 0.70.0 a longer window refuses `elicitation_invalid_request`, because apps
and guards would refuse the record later.

Each record is signed and sent once, so it can wait on one card only. If you lost
the reply to a filing without `dedup_key`, file exactly the same again: you get the
ID of the open card. The order of the records doesn't matter. Filing again with the same `dedup_key` refreshes the open card and returns its ID, as for every card. Every other
filing with a record that waits on another card, or that was already approved,
refuses `elicitation_request_conflict` and stores nothing. You may file a record
again after its card was declined, withdrawn or expired. This holds for all grant
cards and for [grant entries of an automation install card](#automation-install-grant-entries-0510).

The payload's `issuer` must equal the module ID in the daemon's route stamp,
without the `reserved:` prefix. Wrong filers or issuers refuse
`elicitation_requester_refused`. Bad records or payloads return
`elicitation_invalid_request`, naming the field and the decoder's code when one
is available.

The card defaults to Decline. Omit `expires_in_ms` to use the record's
`deliver_until_ms`. A passed delivery deadline or a requested card expiry after
that deadline refuses `elicitation_invalid_request`. Since 0.76.0 so does a payload whose
own `expires_at_ms` has passed, on every card that carries permissions: nobody could use
what the card approves. A repeated filing still returns its open card. If the permission
ends while the card is open, approving it refuses `elicitation_expired` and the card stays
open. On decline, the owner sees
the ordinary `answered` record with `answered_choice_id: "decline"`; `consent.get`,
`consent.await`, and `consent.answers` return no `grant_container_b64url`.

On approval, Cingulate writes the answer and an `unpublished` outbox row in one
transaction. The row contains the `cortexkit-fleet-records` container with the
stored record and payload and the answering device's signer and signature. The
same three owner reads return the signed container in `grant_container_b64url`
(unpadded base64url).
The guard must verify it against its own trusted approval keys before applying
it. See the [app contract](consent-phone-v2.md#grant-cards-0450) and
the [served examples](../../test-vectors/grant-card-v1/README.md).

### Alternative and batch grant cards (0.55.0)

When `catalog.list` advertises `grant-card-alternatives/v1`, a local grant filer
can replace the single record and payload with `grant.alternatives`, an array
of 1–3 closed `{record_b64url, payload_b64url}` entries. Each entry passes the
ordinary grant checks. All entries describe the same head and secret access,
with only the differences allowed by [the payload contract](grant-payload-v2.md#alternative-and-batch-grant-cards-0550).
A worker's own request uses a local `secret_use` card, not a grant card with
alternatives.

The filer may add `grant.local_choices`, a nonempty array of `once` and `session`
without duplicates. `grant.local_statement_b64url` is
required exactly when `local_choices` is present. It contains the unchanged
canonical vault statement, in unpadded base64url, scoped to this head alone and
binding the same head, secret and destination as the rows. It MUST be
`ck-secret-use-statement/v4` with `mode: "fleet"`, no `asking_member_id`, and
`member_id` of `fed-computer:` followed by 32 lowercase hexadecimal digits.
Older agent statements and local-program statements (including
`ck-secret-local-use-statement/v2`) refuse `elicitation_invalid_params` naming
`grant.local_statement_b64url`. It has `"sign_in": true` exactly when the rows have the
action `sign_in`; otherwise the filing refuses at `grant.local_statement_b64url.sign_in`.
The statement must include each offered local
duration. The vault that filed the card settles local
choices, even when a paired device answered. A session is local to that vault's
computer.

**An hour that starts with the yes (0.92.0).** An alternative that ends an hour after
`issued_at_ms` also runs while the card waits. Instead, add
`grant.hour: {"grant_id": …, "from": …}`: a new record id, and the grant id of the
alternative on this card that lasts, without the workers. That alternative must have the
decision `use`, one row, one computer and no `replaces`. The device builds the record from it at the yes, see
the [app contract](consent-phone-v2.md#a-permission-for-an-hour-from-the-yes-0920).

- File it only when `catalog.list` advertises `grant-hour/v1` and `consent.app_features`
  with `grant-hour` names at least one app and none that lacks it. An app that arrives
  later without the feature can only decline.
- It doesn't shorten the card. Give the alternatives a `deliver_until_ms` after the card's
  end, at most 7 days after `issued_at_ms`.
- The id is reserved like that of a filed record, so another card with it refuses
  `elicitation_request_conflict`.
- After the yes, `answered_choice_id` is `grant:<grant_id>`, and `grant_container_b64url`
  has the finished record, whose `issued_at_ms` is the time of the yes. Build the record
  again with `hour_grant` and compare, and verify the signature as always. You may get the
  container from Connected Devices before your read of the answer returns; then wait for
  the answer, which stays readable for 24 hours.

A filing refuses `elicitation_invalid_request` and names `grant.hour`, `grant.hour.from`
or `grant.hour.grant_id` if it breaks one of these rules or also has a prepared hour.
See the [samples](../../test-vectors/grant-hour-v1/README.md).

For the card of a worker, a statement's `durations` may contain `hour` when
`catalog.list` advertises `secret-hour/v1` and `consent.app_features` with `secret-hour`
names at least one app and none that lacks it.
[That hour counts from the yes](consent-phone-v2.md#an-hour-from-the-yes-0870), too.

When `catalog.list` advertises `grant-card-batch/v1`, `grant.records` instead
carries 2–64 closed `{record_b64url, payload_b64url}` entries. **More than 32 only when
`catalog.list` advertises `grant-card-batch-64/v1` (0.100.0);** earlier versions refuse
such a filing. An app that can't review so many yet shows the card and offers only the no.
So look in `consent.app_features` whether every app names `grant-card-batch-64`, and
otherwise file two cards. A batch excludes the
single-record members, alternatives, local choices and local statement. Mixed
holders and per-record computers are allowed. The payloads share one decision;
since 0.70.0 it must be `keep_existing`, the only batch that apps have a page
for. The batch is limited to 64 rows, 64 distinct listed computers and 262,144
decoded payload bytes.

Omitting `expires_in_ms` uses the earliest `deliver_until_ms` across the
entries, also capped by the statement's expiry if there is a local statement.
A passed deadline or explicit expiry beyond any of these bounds is refused.
Filing refusals are `elicitation_invalid_request`, with an indexed path such
as `grant.alternatives[1].payload_b64url.rows[0].holder` or
`grant.records[2].record_b64url.deliver_until_ms` for an entry's failure.

For a signed fleet alternative, `consent.get`, `consent.await` and
`consent.answers` return `answered_choice_id: "grant:<grant_id>"` and the
chosen `grant_container_b64url`. Only that record is queued for publication.
For a local choice, `answered_choice_id` is `once` or `session`; a paired
answer also returns `secret_use_envelope_b64url` and
`secret_use_signature_b64url`. The trusted local Desktop's unsigned route
returns neither. The filing vault verifies the signed answer before granting
anything. If the vault refuses it, the old card remains answered and the vault
files a fresh card; the request still requires approval.

For batch approval the same reads return `answered_choice_id: "approve"` and
`grant_containers: [{grant_id, container_b64url}]` in filing order. Writing the
answer and every outbox row is one transaction. Each computer applies the
records independently after delivery; the answered card does not prove any
computer has applied them. A decline answers `decline` and returns no signed
container or envelope. Expiry never grants. See the [alternative samples](../../test-vectors/grant-card-alternatives-v1/)
and [batch samples](../../test-vectors/grant-card-batch-v2/README.md).

#### Containers with one signature for the whole card (0.75.0)

A person approves a card with several permissions with
[one signature](consent-phone-v2.md#one-signature-for-a-whole-card-0750). Each
container in `grant_containers` then also carries `digests`, the signed list with
the digest of every permission on the card. An app sends such an approval only when
the card says
[`signatureList: true`](consent-phone-v2.md#one-signature-for-a-whole-card-0750), and
offers no approval of the card otherwise: the app has to know before the person
verifies who they are. **So a guard whose permissions are filed on such cards has to
list `signature-list/v1` in its `capabilities.provides`, as soon as it reads these
containers.** Until it does, nobody can approve its cards with several permissions in
an app that sends one signature. Requester reads don't carry the member.

```json
{"record":{…},"signer":{…},"signature":"…","digests":["<sha256>","<sha256>"],"payload":"…"}
```

All containers of such a card have the same `digests` and `signature`, but each one
stands for itself: it can be verified, stored, sent on and revoked without the
others. **Reading them needs `cortexkit-fleet-records` 0.2.2 or later**; an older
version refuses the container as `record_invalid`. A digest in the list can also
belong to the vault's approval envelope, so don't expect a record for each. A
container can be up to `MAX_CONTAINER_BYTES` long.

A card with one signed permission keeps the container without `digests`. Since
0.82.0 a new approval of a card with several signed things always uses one
`grantListSignature`, so its containers carry `digests`. A container approved
before 0.82.0 can still have no `digests` (one signature per record): such
containers stay in the fleet hub and with the guards, so keep reading both.

## Fleet records publishing (0.45.0)

Cingulate sends approved grant containers to the fleet hub's `fleet-records`
bucket at `grant.<record_id>` (`cortexkit_fleet_records::bucket_key`). The bucket
value is the exact encoded signed container with its payload embedded, not the
base64url text from requester reads or another JSON envelope.

Approval commits locally whether or not the hub is available. The publisher
runs at startup and wakes on new approvals. It records the publication time
after the hub acknowledges a new entry or returns identical bytes at that key.
An existing different value is never overwritten. Since 0.78.0, a value with the
same id and the same `payload_digest` counts as the same permission, signed on
another device or at another moment: the hub's container stays and takes the place
of the local one, also on requester reads. A requester can therefore read one container
right after the answer and later another one, with another signature and, if the times
of the record differ, another digest. The payload names the computers, so they are the
same in both. For new answers since 0.87.0, Approvals
recognises a repeat by the digest of each container as originally answered, even
after a replacement. For older answers it compares the bytes it still has.
For any other value Cingulate logs an error and marks the local
row `conflict`. Outages leave the row `unpublished`, with a
retry time and exponential backoff that survive restart. When selecting a delivery,
Approvals uses one clock reading for both the retry time and `deliver_until_ms`,
and it checks the deadline again just before the attempt.
The deadline itself is in time. After it, the row becomes `expired` and no new
attempt starts: every receiver would refuse the record. `ck doctor` reports it. The outbox retains
each row independently of card retention, including published, conflicted and
expired rows. A requester read does not wait for or report hub delivery.

### `fleet.record_publish` (0.78.0)

A person can also sign permissions where no card is shown: while they install from
the Catalog page, or on the Permissions page. This operation takes the containers:

```json
{"method":"fleet.record_publish","params":{"containers_b64url":["…","…"],"subject_names":{"mail-1":"Gmail"}}}
```

```json
{"records":[{"id":"…","record_digest":"…","state":"queued"},
            {"id":"…","record_digest":"…","state":"published","stays_b64url":"…"}]}
```

The callers are the operator apps, as for `consent.answer`, and
`reserved:entorhinal`. Everybody else gets `elicitation_operator_required`. The
params are closed. They hold 1–64 signed containers (32 before 0.82.0) of different ids: `fleet-grant/v1`
with their payloads, and `fleet-deny-lift/v1`, also mixed. Approvals checks their form as on a card and queues all
of them in one transaction, or none. A refusal names the container by its index, for
example `containers_b64url[1]`. The replies are in the order of the request. Each
container repeats the whole signed list, so many large permissions make a large call:
keep it under 1 MiB, and tell the person before they sign if it would be larger.

(0.79.0) The optional `subject_names` is a map of subject IDs to display names
for [history](consent-phone-v2.md#permissions-given-and-denials-lifted-without-a-card-0790)
only. It never affects the records or what they allow. Send it only when the
service advertises `fleet-record-publish-names/v1` or `permissions.prepare`
returns `publish_accepts: ["subject_names"]`; without either sign, omit it.
Something other than a map of strings refuses `invalid_params`. Text a grant
card wouldn't show is ignored, as are IDs that aren't used by a permission in
the call or a known denial it lifts. A name from the call supplies a missing
name for a known denial; a name the denial already had takes precedence. The
map itself is not kept.

`record_digest` is the SHA-256 of the record that is published under this id. A
container for a permission that is already queued or published, with the same id and
the same `payload_digest`, changes nothing. If its bytes are different,
`stays_b64url` holds the container that stays, and `record_digest` is that one's:
**go on with that record, because status and results are kept under its digest.**
Once an unpublished permission's delivery deadline has passed, a fresh container
for the same permission takes its place, even before the next sweep (0.87.0).
Another payload under the same id refuses `elicitation_request_conflict`.

**Lifts** end [shared denials](permissions-v1.md#shared-denials). A lift has no payload,
so only the same record under the same id counts as repeated; another one refuses
`elicitation_request_conflict`. Its signer is a device, and each lift has its own
signature: a container with `digests` refuses, because readers accept a signature list
only beside a permission. Approvals writes a lift to the hub at `lift.<record_id>`. It
waits there like a permission while the hub is away, and it never expires.

The operation decides nothing. A record counts only where its issuer has verified
the signature, so hand the container to the issuer as well if it should count on this
computer at once.

The hub stores records, not authorization decisions. Guards and daemons must
verify signatures and validate records before applying them. Settings use the
same bucket value format but have [a separate operation](fleet-setting-publish-v1.md)
and are never queued.

## Flow-install secret approvals (0.13.0)

Cingulate advertises `flow-install-secrets/v1`. Requesters send these fields only
when that capability is present. Both `reserved:prefrontal` and, since 0.28.4,
`reserved:basal` may file `flow_install` cards with or without secrets; the same
answer rules apply to both requesters. The existing `flow_install.flow` remains
the flow's name; the identity key is **`flow_identity`**, not `flow`.

Inside the otherwise opaque `flow_install` object, supply both new keys or
neither:

```json
{"flow":"daily-fetch","flow_identity":{"flow_id":"daily-fetch","version":7,"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","install_id":"install-A"},"secrets":[{"request_id":"01HF7YAT000000000000000001","statement_b64url":"<unchanged vault flow statement>"}]}
```

`flow_identity` is closed: `flow_id` and `install_id` are 1–256 printable ASCII
bytes, `version` is an integer 1 through 2^53 − 1, and `code_hash` is exactly 64
lowercase hex characters. `secrets` has 1–16 closed `{request_id,
statement_b64url}` objects with unique request ids. Every other install-body key
remains opaque. Cards without these two keys keep their previous behavior.

Basal obtains each statement via the vault's `secret.request_flow_approval`;
core forwards its bytes unchanged. Filing reuses the `secret_use` strict
unpadded base64url and canonical JSON checks (including trailing bits, duplicate
keys, closed shapes and safe integer bounds). The decoded closed statement is
`{v, request_id, member_id, flow, secret, use, durations, request_expires_at_ms}`
with `v: "ck-secret-flow-statement/v1"`. `flow` equals `flow_identity` exactly;
`request_id` equals the entry's ULID; `durations` is exactly `["version"]`.
`secret` has the same closed shape as an agent statement. A login uses
`use: {origin}`; an API key uses `{host, path_prefix, location, methods}`. For
every API-key flow statement version, `methods` must be nonempty and strictly
ascending, with each entry 1–16 uppercase ASCII letters.

Invalid filings store nothing. Named refusal codes are
`elicitation_flow_secrets_pair_required` (one key missing),
`elicitation_invalid_flow_identity` (identity shape/bounds),
`elicitation_invalid_flow_secrets` (entry/statement shape, count or encoding),
`elicitation_duplicate_request_id`, `elicitation_flow_identity_mismatch`, and
`elicitation_invalid_flow_durations`.

Core normally omits `expires_in_ms` under `consent-no-expiry/v1`. A secret-bearing
install still has a deadline: the earliest statement's `request_expires_at_ms`,
or the filed expiry if earlier. Vault flow requests may last up to 24 hours.
An already expired statement refuses `elicitation_expired`; any answer at or
after the deadline does too. Expiry settles the card as `expired` (denied, no
grant), regardless of the supplied `on_expiry`, which is normalized to `deny`.
The decline default is still required.

Only supported paired phones and desktops, or the trusted local Alfonso desktop, may see or answer these
cards, including declines; see the
[answer contract](consent-phone-v2.md#flow-install-secret-approvals-0130).
A phone's install answer records `secret_use_answer` with duration `version`,
all items allowed and the exact envelope SHA-256. A decline records all items
declined without duration/hash. The route's device fingerprint is recorded in
`answered_device`. Repeat answers require the same choice and exact envelope
bytes, as for `secret_use`. A desktop answer records only its choice and
`answered_surface: "operator_app"`. See the
[generated phone vectors](../../test-vectors/flow-install-secrets-v1/README.md).

### Saved-key and connection statements (0.48.0)

When `catalog.list` advertises `flow-install-entry-statements/v1`, a requester
can include either of these local vault statement kinds in `flow_install.secrets`:

| `v` | Field replacing `secret` |
|---|---|
| `ck-secret-flow-credential-statement/v1` | `credential: {id, incarnation, name}` |
| `ck-secret-flow-connect-statement/v1` | `connect: {connect_ref, name, provider}` |

The statements and nested objects are closed; all fields of `credential` and
`connect` are strings and the vault owns their identifier grammar. Neither
statement can carry `asking_member_id`, even as `null`. All other fields have
the v1 meanings and checks above, including the closed `use` shapes (`{origin}`
or `{host, path_prefix, location, methods}`), canonical encoding, and the
`["version"]` duration. A card may mix statement kinds, but all entries still
share one flow identity and serving `member_id`, have distinct request ids, and
omit `asking_member_id` if any entry is a saved key or connection. The earliest
expiry across all entries still bounds the card's deadline. Existing filing
refusal codes apply.

In addition to existing secret-approval requirements, an operator needs
`clientFeatures` containing `flow-install-entry-statements` to read or answer
such a card. List and watch omit it (including pruned removal ids), get returns
`elicitation_not_found`, and answer refuses with
`elicitation_secret_use_approval_required`. Home answers and recorded hashes are
unchanged; see [fleet statements](#fleet-flow-install-statements) for the v2
rules. Cingulate relays the statements unchanged; the operator shows the
entry's name with “Saved key” or “Connection” (and the provider for a connection),
as specified in [Consent card text](consent-card-text-v1.md#flow-install-secret-entry-text).
See the [served samples](../../test-vectors/flow-install-entry-statements-v1/README.md).

### Automation install grant entries (0.51.0)

When `catalog.list` advertises `flow-install-grants/v1`, a `flow_install.secrets[]`
entry can carry the vault's prepared grant instead of a statement. Don't send
these entries to an Approvals that doesn't advertise the capability.

```json
{"request_id":"01HF7YAT000000000000000011",
 "grant":{"record_b64url":"<unsigned fleet-grant/v1 record>","payload_b64url":"<grant-payload/v2>"}}
```

Each entry carries its `request_id` (a ULID, the vault's pending row) and either
`statement_b64url` or `grant`, never both. `grant` is closed and holds the
vault's bytes unchanged. A card may mix grant entries with fleet statements
only; it still has 1–16 entries with distinct request ids.

Approvals checks each grant exactly as it checks a
[grant card](#grant-cards-0450): the canonical record and payload, the payload
against the record's id, computers, digest and issue time, and the delivery
deadline. In addition:

- `issuer` is `claustrum` on both the record and the payload;
- the payload's `decision` is `use` and it holds exactly one row, which follows
  the [grant-payload/v2](grant-payload-v2.md) rules for its subject,
  `destination` and `methods`; the vault uses `subject.kind: "credential"` and
  `subject.id: "credential:<id>"` for a saved key, not `subject.kind: "secret"`
  (used for a flow's own named secret and for agent secrets);
- the row's holder is a `flow` holder whose `flow_id`, `install_id`, `version`
  and `code_hash` equal the card's `flow_identity`;
- the holder's `machine_id` is this computer's Connected Devices machine id: the
  `self` entry of `callosum.computers_read`, the same read that names computers
  on grant cards;
- grant ids are distinct on the card. A grant that waits on another card or was
  already approved refuses as [on grant cards](#grant-cards-0450).

A failed check refuses `elicitation_invalid_request`, naming the entry and the
field, for example
`flow_install.secrets[1].grant.payload_b64url.rows[0].holder.machine_id: must be
this computer's Connected Devices machine id`. A request id that repeats another
entry's refuses `elicitation_duplicate_request_id`. If Connected Devices can't
answer (not reachable, refused, or no reply within 500 ms), the filing refuses
`consent_unavailable`, the existing transient code: nothing is stored, and the
requester retries the same filing.

The card's deadline follows the grant card rules. A filed `expires_in_ms` that
would end after any grant's `deliver_until_ms` refuses, and so does a
`deliver_until_ms` that has passed. Otherwise the deadline is the earliest of
the filed expiry, every statement's `request_expires_at_ms` and every grant's
`deliver_until_ms`: an omitted or statement-derived deadline is clamped to the
grants' delivery, not refused.

Only a reader that declares `flow-install-grants` (and
`flow-install-entry-statements` when the card also has statement entries), in
addition to the existing secret-approval requirements, can read or answer the
card. The [app contract](consent-phone-v2.md#automation-install-grant-entries-0510)
describes the served rows and the answer. An approval carries `grantListSignature`
when the card signs 2 or more things, and one `grantSignatures` entry when it has
one grant entry and no fleet statement; in the answer's
transaction Approvals writes one
`unpublished` row per signed container to the fleet records outbox, and the
[publisher](#fleet-records-publishing-0450) sends each to `grant.<record_id>` as
it does for grant cards.

Requester reads (`consent.get`, `consent.await` and `consent.answers`) of an
approved card add, in entry order:

```json
"grant_containers":[{"request_id":"01HF7YAT000000000000000011","grant_id":"0b0b…","container_b64url":"<signed container>"}]
```

Each `container_b64url` is the unpadded base64url `cortexkit-fleet-records`
container with the stored record and payload and the answering device's
signer and signature. It can also carry
[`digests`](#containers-with-one-signature-for-the-whole-card-0750). Declined, expired and withdrawn cards have no
`grant_containers`. Home statement entries are answered as before; fleet
statements are approved separately at the vault. See the
[served samples](../../test-vectors/flow-install-grants-v1/README.md) and those
[with one signature](../../test-vectors/flow-install-grants-v2/README.md).

#### Fleet flow install statements

When `catalog.list` advertises `flow-install-fleet-statements/v1`, a requester
can relay `ck-secret-flow-connect-statement/v2` and
`ck-secret-flow-credential-statement/v2` in `flow_install.secrets`. Each has the
same closed shape as its v1 counterpart, plus the required `"mode": "fleet"`;
its `durations` is still `["version"]`. A card may mix the two fleet statement
kinds and carry grant rows too. A new filing that mixes home statements with
fleet statements or grant rows refuses `elicitation_invalid_request` and names
the first conflicting entry.

Operator readers must also declare `flow-install-fleet-statements` in
`clientFeatures`. Without it, list and watch omit the card, operator get returns
`elicitation_not_found`, and answer refuses
`elicitation_flow_install_fleet_statements_required`. Requester reads are unchanged.

The device calls `secret.approve` on the vault itself before allowing the card.
Paired devices authenticate that call with their consent key; a trusted local
Desktop can use the vault's unsigned local confirmation path. The vault, not
Approvals, grants the connection or bound credential. On every route an
Approvals answer to a fleet card carries no envelope (`invalid_params` if
supplied), and it records no statement answer. If the card has grant rows, one
signature can cover them and
[the vault's envelope](consent-phone-v2.md#one-signature-for-an-install-card-0750).

## Forwarded secret statements v2 (0.13.1)

When an agent or flow on another paired computer asks for a secret, the home
computer's vault forwards the request and writes a v2 statement. The card is
filed on the asking computer, by its own AFT, Cerebellum or core, to its own
Cingulate, exactly as for v1. A v2 statement is the v1 statement plus one key,
`asking_member_id`, and `v` ends in `/v2`: `ck-secret-use-statement/v2` on a
`secret_use` card, `ck-secret-flow-statement/v2` in `flow_install.secrets`.
`member_id` still names the home vault serving the grant. Canonical bytes,
envelope digests, expiry, idempotency and every other rule above are unchanged.
Legacy requests made on the home computer stay v1, byte for byte.

- A v1 statement must not carry `asking_member_id`, not even as `null`.
- A v2 statement must carry it as `fed-computer:` plus exactly 32 lowercase hex
  characters, different from `member_id` (the home vault never forwards to
  itself).
- A version string from the other family is refused.
- Every statement on one card has the same `asking_member_id`, or none has it,
  so v1 and v2 statements never share a card.

Refusals reuse the existing codes: `elicitation_invalid_request` for
`secret_use`, `elicitation_invalid_flow_secrets` for flow statements. Cingulate
does not compare `asking_member_id` with this computer's identity; the home
vault sets it from the attested forwarding route and grants only a statement
whose digest matches its stored request. Vault vectors and generated cards:
[secret_use](../../test-vectors/secret-use-approval-v2/README.md) and
[flow install](../../test-vectors/flow-install-secrets-v2/README.md).

## Extended secret statements v3 (ck-cingulate 0.16.2)

Extended scopes use `ck-secret-use-statement/v3` for `secret_use` and
`ck-secret-flow-statement/v3` in `flow_install.secrets`, for both local and
forwarded requests. All other fields retain their v1 meanings, except that
`asking_member_id` is present exactly for forwarded requests, with the same
grammar and serving-vault exclusion as v2. Per-card asker consistency is
unchanged; a `secret_use` card also retains its one-agent check. Every statement
on a secret-use or flow-install card must name the same serving vault, because
one home vault holds all agent secrets and flow grants for the account.

The closed `use` shapes are version-specific:

| Version | API key | Login |
| --- | --- | --- |
| v1/v2 | `{host, path_prefix, location}` | `{origin}` |
| v3 | `{rules: [{host, path_prefix}, ...], location}` | `{origins: [...]}` |

Flow API keys additionally require the existing sorted, nonempty `methods` list
beside the legacy fields or `rules`. For v3, `secret.kind: "agent_api_key"`
requires the API-key shape and `"site_login"` the login shape; any other kind
refuses. Unknown keys, mixed shapes and shapes under the wrong version refuse
with the existing invalid-statement codes.

### Scope checks at filing (ck-cingulate 0.28.5)

All secret-use and flow-install statements must be byte-identical to their
canonical JSON encoding. Every statement on a card must have the same `member_id`
and `asking_member_id`. Omission of `asking_member_id` means the request was made
on the home computer; it does not match an explicit asking member.

For API keys in either family and any version, `location` must be one of:

| Form | Suffix |
| --- | --- |
| `authorization_bearer` | None |
| `header:` | A 1–64 byte RFC 9110 token, excluding `host`, `cookie`, `content-length` and `authorization` in any letter case |
| `query:` | 1–64 bytes of `A-Za-z0-9._-` |
| `json_pointer:` | A pointer starting with `/`, at most 256 bytes of `0x21`–`0x7e`, with `~` only as `~0` or `~1` |
| `authorization_basic:` | A user of 1–128 bytes of `A-Za-z0-9._@+-` |

(0.78.0) A rule, and the flat single-host form, may carry `port` beside `host` and
`path_prefix`, and `host` may be an IP address, in every version of the use and flow
statements, fleet ones too. The rules are those of
[grant payloads](grant-payload-v2.md#ports-and-ip-addresses-0780). Send such a
statement only when `catalog.list` advertises `secret-rule-port/v1`.

In v1 and v2, the flat API-key `use.host` must be nonempty and contain no `*`.
In v3, an API key has 1–8 rules, each containing the two string keys
`host` and `path_prefix` and nothing else but a `port`. The host must be nonempty. A wildcard is allowed only
as one leading `*.` with a nonempty suffix and no other `*`; a single-rule
scope must use a wildcard. Rules are strictly ascending bytewise by host, then
by path prefix, then by port number, so duplicate rules refuse. In all versions `path_prefix` is
empty or starts with `/`.

A v3 login has 2–4 origins. Each starts with `https://` and has a nonempty
remainder without `*`. Origins must be strictly ascending bytewise as written,
and no two may be equal after a trailing `:443` is removed. The vault owns host
grammar, public-suffix policy, and scope matching.

These checks apply to new filings, not to answers on previously stored cards.
Refusals identify the statement and rule, using `elicitation_invalid_request`
for secret-use cards and `elicitation_invalid_flow_secrets` for flow statements.

The [served Basal v1.1 corpus](../../test-vectors/basal-flow-install-cards-served-v1.1/README.md)
supersedes v1, whose `flow-secrets` filing used a single non-wildcard v3 rule.

For flow statements, an extended v3 request cannot use either v3 statement tag as
`flow_id`, local or forwarded. A forwarded request (v2 or v3) also cannot use
either v2 statement tag as `flow_id`. A local v3 request may use a v2 tag; local
legacy v1 flow ids remain unchanged.

Envelope bytes, signatures, approvals and the recorded `envelope_sha256` are
unchanged. Cingulate does not render statement `use` content into card text or
labels; it relays all statement bytes unchanged to the phone, which renders the
complete scope. The [pinned vault samples](../../test-vectors/secret-statements-v3/README.md)
cover canonical multi-rule and wildcard scopes and multiple origins.

## Signed secret-use answers and fleet statements (0.55.0)

Cingulate advertises `secret-use-envelope/v1` for signed-statement answers and
`secret-use-statement-fleet/v1` for the statement versions below. The reader
feature is `secret-use-envelope`.

On the signed route, a paired phone or Desktop answers with the existing
top-level `envelope_b64url` plus a top-level `signature_b64url`; there is no
nested `secretUseAnswer` input object. The exact input is:

```json
{"elicitationId":"el_1","choiceId":"allow","clientFeatures":["secret-use-approval","secret-use-envelope"],"envelope_b64url":"<exact signed bytes>","signature_b64url":"<P-256 DER signature>"}
```

The members are required together. The envelope is the exact canonical
`ck-secret-use-envelope/v1` byte string covered by the signature, at most 16,384
decoded bytes. The signature is strict unpadded base64url of a P-256 DER
sequence, at most 72 decoded bytes. Cingulate applies the envelope
binding checks, records the SHA-256 of these exact decoded bytes as
`envelope_sha256`, and never verifies the signature. A bad statement digest, an
envelope made for another statement or card, a malformed or oversize member, or
a signature without an envelope refuses `elicitation_invalid_answer` and leaves
the card pending. Supplying a signature without the reader feature refuses
`elicitation_secret_use_envelope_required`.

The operator answer and readbacks retain the signed route's two strings in
`secretUseAnswer.envelope_b64url` and `secretUseAnswer.signature_b64url`.
Requester get, await, answers, outcomes, and withdraw-of-an-answered-card reads
instead expose top-level `secret_use_envelope_b64url` and
`secret_use_signature_b64url`; the nested requester `secret_use_answer` keeps its
existing fields. Legacy envelope-only answers retain only `envelope_sha256` and
have none of these raw-value members. The trusted local Desktop's unsigned path
carries no envelope or signature, and its answer to Cingulate grants nothing by
itself. On that route the Desktop first commits to its own vault: an unsigned
`secret.approve` after "Verify it's you", which writes the grant and closes the
vault's card. Only then does it send the choice-only `consent.answer`, which
closes the card in Cingulate. The vault voids a choice-only allow that arrives
without that commit and files a fresh card. The
[served samples](../../test-vectors/secret-use-fleet-statements-v1/README.md)
record only the Cingulate step.

The vault decides the actual grant. **Cingulate's acceptance is not the vault's
acceptance.** The filing vault reads the signed answer from its own computer's
Cingulate and verifies the signature against the Connected Devices consent key
named by the envelope's `device_fingerprint`. If it refuses an unknown or revoked
key, wrong fingerprint or changed mode, it grants nothing and files a fresh
card. The old card remains answered, the new card is pending, and `secret.use`
continues to answer `approval_required`.

The app chooses this route **before the press**, from the filing vault's mode
and Cingulate's advertised `secret-use-envelope/v1` capability, never after a
timed-out `secret.approve`. On this route it signs and answers without first
calling `secret.approve`; the filing vault performs that verification when it
reads the answer. A device answers only for a computer with which it is paired.
Connected Devices does not relay through another computer, so a phone must be
paired with the filing computer itself.

Fleet agent-secret statements use `ck-secret-use-statement/v4`. Fleet
local-program statements use `ck-secret-local-use-statement/v2`
with the local v1 shape. Local v2 accepts SSH signing just like local v1:
`program: "ssh"`, `use: "ssh_sign"`, `target` and `key`, with no `secret`,
`expects`, `undoable` or `purpose`. Each fleet version adds required
`mode: "fleet"`, forbids `asking_member_id`, and requires `member_id` to be
`fed-computer:` followed by the issuing vault's 32 lowercase hex Connected
Devices static-key fingerprint (the first 16 bytes of SHA-256 of the issuing
computer's X25519 public key). This identifies a federation member, not a
machine ID. Cingulate accepts these tags only from the release
advertising `secret-use-statement-fleet/v1`; a vault files them only to a
Cingulate that advertises it. Only `reserved:claustrum` may file fleet
statements; a fleet filing from another requester is refused with
`elicitation_requester_refused`. The vault separately checks that `member_id`
is itself and that the mode matches.

A fleet v4 statement may list only `once`, `session` and, since 0.87.0, `hour` in `durations`. A fleet
local v2 statement (sudo or SSH) must offer exactly `["once"]`. Other durations
refuse filing as `statement_invalid`, like other statement shape failures. Legacy
statement versions keep their existing duration rules, including `hour` for v1 SSH.

(0.56.0) A v4 statement's `use` is exactly the `use` a v2 or v3 statement would
carry for the same saved secret: the vault builds it the same way and changes
only `v`, adds `mode: "fleet"` and adds `durations`. A single-destination API
key gives the flat `{host, path_prefix, location}` (`path_prefix` is `""` when
absent) and a single login origin gives `{origin}`. A key saved with rules gives
`{rules: [{host, path_prefix}, ...], location}` and a multi-origin login gives
`{origins}`, both sorted. Cingulate accepts either family on v4 and applies the
same scope checks as for the version that uses that form; the flat API-key form
requires `secret.kind: "agent_api_key"` and `{origin}` requires `"site_login"`.
v1 and v2 still accept only the flat forms and v3 only the extended forms.
Local-program statements are unchanged.

(0.87.0) A v4 statement whose `secret.kind` is `site_login` may have `"sign_in": true`: the
yes then also covers pressing the website's sign-in button. It is absent otherwise; `false`,
another kind of secret and every other statement version refuse as `statement_invalid`. File
it only when `catalog.list` advertises `secret-sign-in/v1` and `consent.app_features` with
`secret-sign-in` names at least one app and none that lacks it. The form for a lasting
permission is in [grant-payload-v2](grant-payload-v2.md#signing-in-with-a-saved-login-0870).

An envelope for either fleet statement names the device consent key by its SHA-256
fingerprint (64 lowercase hex characters, as for a `grantSignatures` signer).
Cingulate does not compare this value with the route's 32-hex pairing fingerprint;
the vault looks up and verifies the key. `grant_expires_at_ms` must equal
`issued_at_ms + 600000` for `once`, `issued_at_ms + 3600000` for `hour` or
`issued_at_ms + 86400000` for `session`.
The requested duration must appear in the statement. A local v2 sudo or SSH statement
offers only `once`; `hour` and `permanent` are never fleet envelope durations.
The same rules apply to signed local choices on grant cards. An invalid fleet
fingerprint, duration or expiry refuses `elicitation_invalid_answer`.

(0.57.0) On a fleet card, `allow` requires both `envelope_b64url` and
`signature_b64url`. An `allow` whose envelope covers any fleet statement but
carries no `signature_b64url` refuses `elicitation_invalid_answer` and leaves
the card pending, because the filing vault cannot verify it and would grant
nothing. Such an answer is therefore never stored or read back. `decline`
still needs neither member, and forwarded-mode statements keep their legacy
envelope-only answers.

Fleet cards are visible only to readers declaring both `secret-use-approval`
and `secret-use-envelope`: list and watch omit them for other readers, get
refuses `elicitation_not_found`, and answer refuses
`elicitation_secret_use_envelope_required`. Older statement cards and their
legacy answers are unchanged. A fleet card adds `secretUse.computer`:

```json
{"member_id":"fed-computer:11111111111111111111111111111111","machine_id":"22222222222222222222222222222222","short_id":"11111111","name":"Study computer","name_source":"paired","clash":false}
```

It names the issuing vault, normally the computer serving the card. `member_id`
is the full federation member from the statement, not a machine ID. Cingulate
matches its fingerprint against the local and paired Connected Devices rows.
Only a matching row supplies `machine_id`, which a reader may compare to the
serving computer's machine ID. `short_id` is the shortest unique fingerprint
prefix on the card, at least eight characters. A fleet secret-use card shows
only one issuing computer, so `clash` is `false`. A listed name has
`name_source: "paired"`; an unmatched member omits `machine_id` and shows
`Unknown computer ‹short_id›` with `name_source: "unknown"`. If a matching row
has no name, it uses the same unknown name but still supplies `machine_id`. The
[fleet statement samples](../../test-vectors/secret-use-fleet-statements-v1/README.md)
and [signed-answer samples](../../test-vectors/secret-use-envelope-v1/README.md)
are generated through the real handlers.

## Config-plan requester (0.21.0)

Callosum checks `catalog.list` for `consent-config-plan/v1` before it files. Only the full daemon-attested principal
`reserved:callosum` may file, get, await, withdraw or report on `config_plan`.
Every other principal is refused `elicitation_requester_refused`. Callosum may
file no other kind. No carried agent or session scope is required. Ownership is
Callosum's principal, not its transport session or scope. Federated requester
scopes cannot file these cards. The daemon is the subject: **This computer's
settings**. Even if the filing route has a scope, the card has no agent, asker or
`head` attribution field (the asking worker's parent session), and produces no
agent/session notices. Scope-less person-facing escalated,
settled and withdrawn notices still drive phone pushes/retractions, as on other
cards. Notification metadata never includes change values or signed bytes.

`consent.request` params are closed, including the typed plan and every nested
section object and row, and the rows of the two
[lists beside the plan](#what-changes-in-words-0780). Unknown keys refuse `elicitation_invalid_request`. Example:

```json
{"kind":"config_plan","expires_in_ms":300000,"binding":{"correlation":"fake-correlation"},"config_plan":{"plan_digest":"fake-plan-digest","base_revision":"42","apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},"changes":[{"module_id":"example-module","project_id":"example-project","path":"settings.enabled","old":false,"new":true,"old_source":"default","new_source":"project","apply":"live"}],"other_sections":{"policy_changes":[{"example":true}]}}}
```

| Field | Rule |
|---|---|
| `expires_in_ms` | Optional integer, 1–300,000; a null is refused. Left out (0.77.0), the card waits until it is answered or withdrawn. Leave it out only when Approvals lists `config-plan-no-expiry/v1` in `capabilities.provides`; an older version refuses the filing. |
| `binding` | Required opaque JSON object, at most 4,096 serialized UTF-8 bytes. Returned only to the requester, never the phone. |
| `dedup_key` | Optional, with the existing pending-card dedup/refresh behavior. |
| `config_plan.plan_digest` | String, 1–128 UTF-8 bytes. |
| `config_plan.base_revision` | Nonempty decimal string (ASCII digits only). Not a JSON number. |
| `config_plan.changes` | Required array of 0–64 closed field-change rows. |
| row `module_id`, optional `project_id` | Strings, 1–128 UTF-8 bytes each, on one line without control or invisible formatting characters (since the version after 0.90.0, also for `path` and a program's `input`). A present project id cannot be null. |
| row `path` | String, 1–1,024 UTF-8 bytes. |
| row `old`, `new` | Required recorded JSON values, including null; at most 4,096 serialized UTF-8 bytes each. Approvals doesn't look for hidden characters in them. |
| row `old_source`, `new_source`, `apply` | Strings, 1–64 UTF-8 bytes each. `apply` is open; known values are `live`, `module_restart`, `daemon_restart`, `next_supervision`, `route_rebind`. Unknown values are preserved. |
| `config_plan.apply` | Required closed object with four required members: `operation`, `rollback_to`, `modules`, `review`, and optional `rollback_programs`. Present null is invalid. |
| `apply.operation`, `rollback_to` | Operation is exactly `change` or `rollback`. `rollback_to` is a nonempty ASCII decimal string exactly for rollback; otherwise it is null. Both members are required. |
| `apply.modules` | Required array of 0–64 closed rows, unique by `module_id` (1–128 UTF-8 bytes). Every row requires all seven members below. |
| module `transition` | Exactly `live`, `module_restart`, `route_rebind`, `next_start` or `daemon_restart`; unknown transitions (including `next_supervision`) refuse. Unlike a field row's open `apply` string, this is a closed enum. |
| module `whole_generation`, `waits_for_next_start`, `waits_for_daemon_restart` | Required booleans. |
| module `deferred_live_fields`, `explanation` | Required array of 0–64 paths (1–1,024 UTF-8 bytes each), and required plain-text explanation (1–512 UTF-8 bytes). |
| `apply.review` | Required null or closed object `{"supervisor_reconcile":true}`; false is invalid. |
| `apply.rollback_programs` | Optional array of 0–64 closed rows `{module_id, input, approved_then, on_disk_now}`, allowed only for `operation: "rollback"`, even when empty. Module id is 1–128 UTF-8 bytes; input is 1–1,024 UTF-8 bytes. Both values are required recorded JSON, including null/redaction, with the same 4,096-byte cap as change-row `old`/`new`. No `reason` member; Callosum drops the daemon's reason before filing. |
| `config_plan.affected_projects` | Optional array of 0–64 unique project ids, each 1–128 UTF-8 bytes. |
| `config_plan.policy_changes` | Optional array of 0–64 closed rows: `kind`, conditional `module_id`/`layer`, required `old`/`new`, optional `reason`. |
| policy `kind`, `module_id` | Kind is exactly `declaration`, `subc_jsonc`, `reviewed_program` or `layer_file`. `module_id` (1–128 UTF-8 bytes) is required except for `subc_jsonc`, where it must be absent. |
| policy `old`, `new`, `reason` | For non-`layer_file` kinds, values have the same JSON/redaction form and 4,096-byte cap as field changes. Optional reason is at most 512 UTF-8 bytes. |
| `layer_file` policy `layer`, `old`, `new` | `layer` is required, 1–64 UTF-8 bytes, and allowed only on this kind. Each value is a closed `{"absent":true}` or `{"sha256":"<64 lowercase hex>","bytes":<non-negative integer>}` object. `reason` must be absent. |
| `config_plan.launch_manifests` | Optional array of 0–64 closed entries `{module_id, origin?, programs, program_changed_since_target?, program_changed_since_active?}`, unique by `module_id` (1–128 UTF-8 bytes); optional origin is 1–64 UTF-8 bytes when present, never null. |
| manifest `programs` | Required array of 0–16 closed rows `{input, old, new}`; input is 1–1,024 UTF-8 bytes. Values have the same JSON/redaction form and 4,096-byte cap as field changes. Every entry needs at least one program or one program-change flag. A flag-only entry carries `programs: []` and may omit origin. |
| manifest `program_changed_since_target`, `program_changed_since_active` | Optional flags, present only as literal `true`; false, null and every other value refuse. Either or both flags mean the module restarts on the plan's program. |
| `config_plan.other_sections` | Optional object of section name to raw JSON, at most 16,384 serialized UTF-8 bytes in total. Present null is invalid. The phone displays unknown sections raw, and nobody can approve a card that has one. A filing that contains `other_sections.not_shown` is refused: Approvals uses that name itself (0.70.0). |
| `config_plan.files` (0.70.0) | Optional array of 1–64 closed rows `{module_id, operation, scope, scope_id, folder, file}`, every member required: the settings files of a project or a workspace that this approval accepts. `operation` is exactly `write` (the service writes the change into the file), `adopt` (somebody changed the file by hand, and it is accepted as it is) or `removed` (somebody deleted the file by hand, and the plan accepts that it's gone). `scope` is exactly `project` or `workspace`. `module_id` and `scope_id` are 1–128 UTF-8 bytes; `folder` and `file` are 1–1,024 UTF-8 bytes. No two rows have the same `module_id`, `scope`, `scope_id`, `folder` and `file`; a file moved from one folder of a project to another is a `removed` and an `adopt` row. `file` is relative to `folder`: no leading `/` or `\`, no drive letter, and no empty, `.` or `..` segment, where both `/` and `\` separate segments. |
| `config_plan.safety_level` (0.70.0) | Optional closed object `{old, new}`, both members required: the level that the plan sets for the whole computer. `new` is exactly `open`, `balanced`, `careful` or `locked`. `old` is one of those, `custom` (the settings matched none of the levels) or null (unknown). `old` may equal `new`: a plan can put changed settings back to the same level. |
| `config_plan.replaces_unreadable_settings` (0.70.0) | Optional closed object `{module_id, message, path?}`: that module's own settings couldn't be read, and approving replaces them completely. `module_id` is 1–128 UTF-8 bytes, `message` 1–512 and `path`, when the file is known, 1–1,024. |

`apply` explains when settings take effect and which restarts or reconciliation
are needed. Its explanation renders as literal plain text, not HTML or Markdown;
as with other card explanations, controls U+0000–U+001F and U+007F–U+009F
other than U+000A newline are refused,
and whitespace is preserved. `affected_projects` identifies the projects touched by the plan.
`policy_changes` exposes changes to authority separately from ordinary settings;
`subc_jsonc` records changes to the daemon's subc.jsonc policy configuration.
its `layer_file` kind records settings-file edits with no effective setting change,
including comments, formatting, same-value replacements, creation and removal.
`launch_manifests` shows the programs that will be launched, so approval covers
executable changes as well as settings. The phone words `program_changed_since_target`
as "Its program changed since that version. It restarts on the program now on disk."
and `program_changed_since_active` as "It is running an older program. It restarts
on this plan's program." `apply.rollback_programs` shows which program will run,
comparing what was approved then with what is on disk now. A `route_rebind` module
keeps running; its connections close and reopen under the new settings before
the change counts as active. Phone wording: "This module's open connections close
and reopen under the new settings." The daemon's `next_supervision` is mapped by
Callosum to `next_start`, not added to the closed transition set.
`changes` shows the field-level values
and their sources; `other_sections` retains anything the typed reader cannot yet
render, keeping such a card Decline-only.

At least one row must exist across `changes`, `policy_changes`,
`launch_manifests` (whose entries each need a program or flag) and, since
0.70.0, `files`; `replaces_unreadable_settings` also counts as a plan by itself.
Restart scope, rollback program detail, affected projects or `safety_level`
alone is not a plan. Missing required members, invalid types/enums, duplicate ids, empty plans
and every exceeded cap refuse `elicitation_invalid_request` at filing, never
truncate. Optional lists and optional row strings cannot be present null.
The phone must render every section before approval; nonempty `other_sections`
remains Decline-only. Historical stored cards without `apply` still read, but
offer only decline, and approval attempts refuse `elicitation_invalid_choice`.

The existing 1,310,720-byte frame bound remains. Cingulate fixes the card presentation and
options: `approve` (effect `choose`) and `decline` (effect `decline`, default),
with `on_expiry: "deny"`. Silence, timeout, expiry and errors never approve.
Success is `{"elicitation_id":"el_1"}`. Use owned `consent.get
{elicitation_id}` or `consent.await {elicitation_id,timeout_ms}` (0–120,000 ms)
to read the snake_case record. Pending records start at `answer_seq: 0`.
Each new accepted answer increments `answer_seq`; identical retries of the same
settled choice and signed bytes do not increment it. Conflicting retries never
replace an answer. After an approval, reads include these fields unchanged:

```json
{"answer_seq":1,"answered_choice_id":"approve","statement":"_wABeCBub3QtSlNPTgo","signature_b64url":"AQIDBA"}
```

This is a historical record excerpt; full get/await replies are in the
[handler-generated samples](../../test-vectors/config-plan-v3/README.md).
Every typed section is stored and returned unchanged in requester get/await and
phone get/list/watch, including reopened rounds. Nested member names stay snake_case.
`statement` is unpadded base64url of at most 4,096 decoded bytes;
`signature_b64url` is unpadded base64url of at most 1,024 decoded bytes. Invalid
signature encodings are refused `elicitation_invalid_request`. Approve requires
both fields; decline may carry either or neither. Cingulate stores and returns
the exact strings byte for byte. See the version check below for supplied
statements. **Only Callosum verifies the answer.**

Phone `consent.answer` accepts optional `expectedRound`, a non-negative JSON
integer in the same camelCase style as `elicitationId`. Omission means round 0.
Inside the recording transaction, Cingulate checks it against the card's current
`round` (also 0 when omitted on the card) before exact-retry and replay checks.
A mismatch returns the typed answer result
`{"ok":false,"code":"round_changed","detail":{"currentRound":1}}`
without recording an answer. The phone must reread the card and obtain a new
decision for its current round. Other card kinds ignore this member, preserving
the existing handling of unrelated answer params.

After the round check, an exact retry of the current round's recorded choice
and signed strings remains `alreadyAnswered: true`, also after the deadline
(0.76.0). Otherwise, the SHA-256 of
the decoded statement bytes is checked against every recorded answer on this
card, across all rounds and choices. A reused digest returns
`{"ok":false,"code":"statement_reused"}` without recording anything, even if
the signature or choice differs. A new answer in a reopened round needs both
the matching `expectedRound` and fresh statement bytes. These are typed answer
result refusals, not code/message transport errors. Cingulate already stores
the digest in `config_plan_audit`; no new schema migration is required.

### Cards without a deadline (0.77.0)

A person can be away for days while a settings change waits. Such a card has no
`expires_at_ms`, and only an answer or `consent.withdraw` ends it. It survives
restarts of Approvals, of the requester and of the service, because it belongs to
the requester's principal and not to a session.

- After a restart, read the card by the id you kept before you file again. The
  same plan under the same `dedup_key` returns the open card, but once that card
  is answered, the filing makes a new one and the person is asked twice.
- If you stopped between a filing and its reply, you have no id. Look the card up by
  its key, as described [below](#find-a-card-by-its-key-0770).
- An answer stays readable for 24 hours after it was given. After that the card's
  id refuses `elicitation_not_found`.
- `consent.report_unverified` works in those 24 hours and opens the card again,
  without a deadline as before.

Filing a changed plan under the same `dedup_key` withdraws the open card and files a
new one. Agent Coordination gets the ids of the replaced cards in the new card's
`escalated` notice (`fields.replaces`, newest first, at most 16), so that a phone
needn't ring for every change. The notice of a card that asks again after
`consent.report_unverified` has no `replaces` and always rings.

See the [served samples](../../test-vectors/config-plan-waiting-v1/README.md).

### A module's own cards (0.87.0)

The owner of a card is your module together with the session on whose route you filed it.
Only on that route can you read the answer, so an answer that comes after the session's
call has ended waits until the session calls you again. If `capabilities.provides`
contains `consent-own-cards/v1`, you can also reach these cards on **your own route**: as
`reserved:<module>`, without a scope and without a carried agent id.

- `consent.answers {"since": n, "all_scopes": true}` returns the answers to every card of
  your module. This reader has a position of its own, so keep its `cursor` apart from
  those of the sessions.
- `consent.ack {"cursor": n, "all_scopes": true}` acknowledges them. The answers are then
  gone for the sessions' readers as well, so read in one of the two ways, not in both.
- `consent.get`, `consent.withdraw`, `consent.detach` and `consent.report_execution` take
  the id of any card of your module. `consent.await` still needs the session's route.
- When the session has ended and nobody has reported what became of its answer, Approvals
  enters `approved_not_executed` with the reason `session_ended`. Your report replaces
  that. You can send it for 24 hours after the answer, also after you've acknowledged it.

Without `all_scopes` the two feed calls work as before. Any value but `true` is refused
with `elicitation_invalid_request`, and a route with a scope with
`elicitation_requester_refused`. The card of another module is refused with
`elicitation_not_owner`, like an id that Approvals doesn't know. The answers stay readable
for 24 hours, as everywhere, also if the session they were for has ended. An answer that a
session has acknowledged doesn't come again here. To hear of an answer without asking again and again, listen to
the message bus for the [settled-card event](../../test-vectors/card-settled-v1.1/README.md).

See the [recorded samples](../../test-vectors/consent-own-cards-v1/README.md).

### Find a card by its key (0.77.0)

`consent.get {"dedup_key": "…"}` returns your open card under that key, even if
`consent.report_unverified` reopened it after a later filing was withdrawn (0.87.0).
If none is open, it looks up the newest filing, retained for 24 hours after settlement. It works for
every requester and kind, counts per owner like the key itself, and needs
`consent-get-by-key/v1` in Approvals' `capabilities.provides`. Send either
`elicitation_id` or `dedup_key`; both or neither refuses
`elicitation_invalid_request`. `elicitation_not_found` means that no such card was
filed or that it is no longer kept.

### Settings files, safety level and replaced settings (0.70.0)

`config-plan-files/v1` in the serving module's `capabilities.provides` means that
Approvals accepts `files`, `safety_level` and `replaces_unreadable_settings`.
Send them only to a service that lists it: an older one refuses the filing. A
present null is refused for each of them, as elsewhere in the plan; only
`safety_level.old` may be null.

A person reads `folder`, `file`, `message` and `path` before deciding. Each is
one line: control characters, line and paragraph separators, and invisible or
bidirectional formatting characters (Unicode categories Cc, Zl, Zp and Cf) are
refused.

An app receives the three members only if it declares
`clientFeatures: ["config-plan", "config-plan-files"]`. Any other `config-plan`
app gets the card without them, with their names in `other_sections.not_shown`,
and can only decline it; see the
[reader contract](consent-phone-v2.md#settings-files-safety-level-and-replaced-settings-0700).
The requester's own `consent.get` and `consent.await` always return the plan as
filed. The signed statement has no new claims, and `plan_digest` remains the
requester's own value. Repeating a filing with the same `dedup_key` compares
these members like the rest of the plan. See the
[served samples](../../test-vectors/config-plan-files-v1/README.md).

### What changes, in words (0.78.0)

An app sees only ids, paths and raw values in a plan. The service that writes the
plan knows the names of the settings and how the settings page writes their values.
`config-plan-texts/v1` in the serving module's `capabilities.provides` means that a
`config_plan` filing may carry both in words, **beside** `config_plan` and never
inside it. An older service refuses such a filing.

```json
{"kind":"config_plan","binding":{},"config_plan":{"…":"…"},
 "field_texts":[{"module_id":"example-tools","module_name":"Example Tools","path":"/wait","title":"Waiting time","from":"30 min","to":"2 h 15 min"}],
 "field_directions":[{"module_id":"example-tools","path":"/wait","direction":"unknown"}]}
```

| Field | Rule |
|---|---|
| `field_texts` | Optional array of closed rows `{module_id, module_name, path, project_id?, title, from, to}`. |
| `field_directions` | Optional array of closed rows `{module_id, path, project_id?, direction}`. |
| the rows of a list | Exactly one for each row of `config_plan.changes`, in the same order, with the same `module_id`, `path` and `project_id`. A change without a `project_id` has a row without one. |
| `module_name`, `title` | Strings of 1–120 characters, not blank, without control characters or line breaks (U+2028 and U+2029 included). |
| `from`, `to` | Strings of at most 120 characters, without control characters or line breaks. They may be empty. |
| `direction` | 1–32 lowercase letters or `_`, such as `loosens`. The words are open; an app treats one that it doesn't know as `unknown`. |

- **Each list may come without the other.** A null in place of a list is refused.
- **One wrong row refuses the whole filing** with `elicitation_invalid_request`, and so
  does either list on another kind of card. The person reads the text and signs the
  plan, so a text that belongs to another change must never be shown. The message
  names the row by its index, for example `field_texts[1]`, and never quotes its text.
- **Hidden characters** in `module_name`, `title`, `from` and `to` are replaced after
  these checks, with the set of [other card text](#hidden-characters-in-card-text-0700).
- **They are only for showing.** They aren't part of the statement that the person
  signs, of `plan_digest` or of the answer. `consent.get` and `consent.await` return
  them beside `config_plan`, as stored.
- **Other words don't replace the card.** The same plan filed again under the same
  `dedup_key` keeps its card and its id, with the lists of the last filing, or
  without them if that one had none. A changed plan gets a new card, as before.
- The [history of answers](consent-phone-v2.md#history-of-answers-0780) names the
  changed settings and their modules from `field_texts`. It never holds a value.

Apps read them as `fieldTexts` and `fieldDirections`; see the
[reader contract](consent-phone-v2.md#what-changes-in-words-0780) and the
[served samples](../../test-vectors/config-plan-texts-v1/README.md).

### Who changed a setting, and what the two answers do (0.89.0)

`config-plan-authors/v1` in `capabilities.provides` means a settings card can
carry `changed_by` and `answer_words`. Both are optional. Send them beside
`config_plan`, not inside it. A null is refused, as are unknown members and
either member on another kind of card.

A Fonso is an AI agent with a name of its own.

| Member | Rule |
|---|---|
| `changed_by` | One or more rows: `{module_id, path, project_id?, authors?, others?}`. A row must match a change, including whether it has a `project_id`. Name each change at most once, in any order. Leave out changes whose authors aren't known. |
| `authors` | When present, one to four objects: `{agent_id?, by, worker?, description?}`. A row needs authors, `others: true`, or both. |
| `agent_id` | When present, 1–128 ASCII letters, digits, `_` or `-`. |
| `by` | 1–32 lowercase ASCII letters or `_`. The words are open. `command` means the file changed while a command of that Fonso ran. It does not say who made the edit. |
| `worker`, `others` | Each is `true` or absent. `others` means someone or something else also changed the file. |
| `description` | The Fonso's own words, when available. One line of 1–200 characters. |
| `answer_words` | Exactly `{approve, decline, note}`. The two labels are 1–40 characters each. The note is 1–240 characters. Each is one line. |

The description, labels and note cannot contain control characters or line
breaks. [Hidden characters](#hidden-characters-in-card-text-0700) are replaced.
These members are only for showing. They do not change the default, the
effects of the answers, the signed statement or any digest.

With the same plan and `dedup_key`, the open card keeps the first `changed_by`
and the first `answer_words` it received, even if a later filing changes or
omits them. If either was missing, the card can take it from a later filing
without changing its id. A changed plan gets a new card.

Requester reads show `changed_by`, `answer_note` and the served option labels.
The history keeps the label of the button the person pressed. See the
[app contract](consent-phone-v2.md#who-changed-a-setting-and-what-the-two-answers-do-0890)
and the [served samples](../../test-vectors/config-plan-authors-v1/README.md).

### A code for what declining does

When `capabilities.provides` lists `config-plan-decline-does/v1`, a `config_plan`
filing may include `decline_does` beside `config_plan`. It is independent of
`answer_words`: either, both or neither can be sent. The code must match
`[a-z][a-z0-9_]{0,31}`. Null, other forms and use on another kind of card are
refused with `elicitation_invalid_request`.

- `leaves_the_file`: declining leaves the file as it is, without accepting its
  new settings.
- `restores_the_file`: declining puts the approved contents back in the file.

Approvals passes other well-formed codes through unchanged. Requester reads show
`decline_does`. A repeat under the same plan and `dedup_key` keeps the same card
and its first code, even when the new filing omits it or sends another one. A
repeat can fill in a missing code without changing the card id. The code describes
the decline; it does not change the answer rules and is not part of the signed
statement or any digest. See the [app contract](consent-phone-v2.md#a-code-for-what-declining-does).

### Local Alfonso Desktop config-plan answers (0.52.0)

`config-plan-local/v1` in the serving module's `capabilities.provides` means the
verified local Alfonso Desktop can answer this computer's plans. Older services
refuse those local answers. Readers still declare `clientFeatures: ["config-plan"]`.
Approvals accepts `ck-config-consent-local/v1` only on the daemon-stamped direct
local route with `operator_app: alfonso-desktop`, and `ck-config-consent/v3` only
on a paired phone or paired Desktop route. Approve still requires both signed
fields; either route can omit them on a decline. If a statement is supplied,
Approvals reads only its top-level `v` within the existing decoding bounds. A
wrong kind, unreadable supplied statement or ineligible route at card admission
refuses `elicitation_config_plan_required` without recording an answer. The
generic `elicitation_operator_required` gate still precedes card lookup for
callers without an operator surface.

Callosum's `consent.get` and `consent.await` report a local answer with
`answered_surface: "operator_app"` and no `answered_device`. Paired answers
retain the 32-hex `answered_device` and omit `answered_surface`. The local
statement's `local_key_fingerprint` replaces `device_fingerprint` and `pairing_id`;
all other statement claims retain their v3 names. Callosum alone interprets the
other claims and verifies the signature, using the computer's registered local
key for local answers. See the [served samples](../../test-vectors/config-plan-local-v1/README.md)
and the [reader contract](consent-phone-v2.md#local-alfonso-desktop-config-plan-answers-0520).

### `consent.report_unverified`

Callosum reports an answer that failed verification:

```json
{"elicitation_id":"el_1","answer_seq":1,"code":"signature"}
```

Params are closed; `code` is exactly `time`, `plan`, `decision`, `signature` or
`key`. The card must be answered and still within its original expiry, if it has one. A stale
or nonexistent `answer_seq` refuses `elicitation_invalid_request`, naming
`answer_seq`; an expired card refuses `elicitation_expired`. Wrong kind or
principal refuses `elicitation_requester_refused`. A valid report atomically
returns the card to pending for its remaining lifetime, removes the old current
answer/feed row, advances the person-notice round and preserves prior answer metadata
in the audit. No old choice or signed bytes remain in the pending projection.
The response is the current requester record; it and the phone projection add:

```json
{"round":1,"unverified":{"code":"signature","reported_at_ms":10000}}
```

The phone shows “The approval couldn't be verified. Nothing was changed.” A new
answer clears `unverified`, receives `answer_seq: 2`, and is verified again by
Callosum. A repeated report on an already pending card is refused.

If another card is open under the same `dedup_key` by then, because the plan was
filed again after the answer, that card asks instead (0.76.0): the reported card
becomes `withdrawn`, the report succeeds and returns it, and the audit keeps its
code. If the open card has the same `config_plan`, it carries `unverified` too, so the
person learns that the first approval didn't count. Its `round` doesn't change.

Awaiters and
pending revisions are notified on reopening just as for a new pending card.
Phone list/watch/get records and requester get/await records carry the same
`round` as the current round's person notices: a JSON integer reopen count,
omitted on the initial round and never emitted as 0. The value remains on that
round's answered or otherwise settled record. A higher round supersedes a final
copy of the same elicitation id and shows it as pending again; `answer_seq` is
an answer-attempt counter, not a substitute for this record identity rule.
Each reopened `config_plan` sends a fresh scope-less `escalated` person notice
and phone pointer with `eventAtMs` equal to `reported_at_ms`, not the original
creation time. Person lifecycle notices have an optional nonnegative integer
`round`: the number of times the card has reopened. Round zero is omitted, so
existing notices and the initial round remain byte-identical. The outbox and
Core's intake, phone-push receipts and settled/withdrawn checks key each notice
by `(elicitation_id, purpose, round)`, interpreting an omitted round as zero.
Earlier rounds remain as outbox history. Each round queues its own `settled`
notice when the phone answers; that notice is delivered before the next round's
`escalated`, including across delivery retry backoff. The exact four-notice
sequence is in `person-notices-two-rounds.json` in the served samples. Core must
ship round-aware intake and phone-push handling before reopening is deployed.
`consent.withdraw` and the expiry sweep retract pending cards normally. No
execution report, detach, ack or answer-feed operation is admitted to Callosum.
Payloads are pruned 24 hours after settlement. The audit
retains choice, sequence, answer time, statement SHA-256 and decoded length, and
unverified code/time, never statement or signature bytes.

## Sealed text input (0.23.0)

An ordinary `kind: "consent"` card may carry an optional `inputs` array:

```json
{"inputs":[{"kind":"sealed_text","id":"password","label":"Sudo password","max_bytes":64,"hpke":{"suite":"X25519-HKDF-SHA256/HKDF-SHA256/ChaCha20-Poly1305","public_key":"<unpadded-base64url-32-bytes>"}}]}
```

There is at most one input. Its `id` follows the existing option-id rule
(nonblank string); `label` is a nonblank string. `max_bytes` is a JSON integer
from 1 through 4,096, limiting the plaintext's **UTF-8 bytes**, not characters.
The suite string must match exactly; the public key must be canonical unpadded
base64url decoding to exactly 32 bytes. The array and its input/HPKE objects
have closed shapes. Present null, malformed fields, unknown fields, extra
inputs, and inputs on any other card kind refuse `elicitation_invalid_request`
before a card exists. In particular, `secret_use`, `sandbox_escape`, `vault_access`,
`vault_recovery_passkey`, `config_plan`, flow-install/package and `tool_permission` cards cannot carry
inputs: tool permissions can be answered by an agent rather than the person,
so they cannot collect a person's typed secret.
AFT is admitted to ordinary consent so it can file the one-time public key, on a
daemon-stamped agent scope. Served samples for this scoped identity are in
[`sealed-text-v1.2`](../../test-vectors/sealed-text-v1.2/README.md); v1 and v1.1 remain unchanged.

For all `ConsentRequest` options, `id` is 1–64 Unicode characters and `label` is
1–200 Unicode characters. Both must be nonblank and contain no control characters
(U+0000–U+001F or U+007F–U+009F); ids must be unique.

Get, list and watch cards carry the input definitions as filed, with
[hidden characters](#hidden-characters-in-card-text-0700) in `label` replaced; nested
member names stay snake_case on phone and desktop too. `round` is unchanged
(ordinary cards remain round 0, omitted as today). Notices carry at most
`"input": true`, or omit it; they never contain a public key, `enc`, ciphertext
or answer fingerprint. No notice, outbox, audit row or log includes sealed bytes.

The person answers through the existing phone/desktop operator operation:

```json
{"method":"consent.answer","params":{"elicitationId":"el_1","choiceId":"allow_once","expectedRound":0,"inputs":[{"id":"password","enc":"<unpadded-base64url-32-bytes>","ciphertext":"<unpadded-base64url-sealed-bytes>"}]}}
```

An approving (`effect: "grant"`) choice requires exactly the filed input; a
decline requires none (absent or empty array). Input on a card without a filed
input is invalid. Cingulate checks only shape: matching id, canonical unpadded
base64url `enc` decoding to exactly 32 bytes, and ciphertext decoding to between
17 and `max_bytes + 16` bytes inclusive. It does not decrypt, verify HPKE, or
interpret plaintext. Malformed/missing/extra answer inputs refuse
`elicitation_invalid_answer` and leave the card open. Existing `expectedRound`
handling is unchanged (ordinary consent ignores it). Exact retries of the
recorded choice and the same `enc`/ciphertext bytes return the recorded outcome
with `alreadyAnswered: true`, without a new settlement, write or notice. A
different settled answer conflicts as before.

Only the daemon-stamped filer can read encrypted answer bytes, through
`consent.get` / `consent.await`. The filed definitions remain in `inputs`; the
separate `answer_inputs: [{id, enc, ciphertext}]` holds the sealed answer. Every
other projection, including phone/desktop read-back, feeds and
`permissions.list_all`, can show only `input_supplied: true` in place of the
answer bytes. No requester-body identity can confer access.

The filer calls `consent.release_inputs {elicitation_id}` after consumption.
It deletes sealed bytes from the answer row and returns `{"released":true}`;
repeat calls return the same result. A non-filer is refused by existing
owner/operator admission (`elicitation_not_owner` or
`elicitation_requester_refused`). Filer reads after deletion omit `answer_inputs`
and show `input_released: true` instead; other readers retain only
`input_supplied: true`. Release does not change the recorded decision.

Withdrawal and expiry also delete the encrypted answer, even if already
answered. A durable sweep deletes it at the latest ten minutes after settlement;
startup runs that sweep so downtime cannot extend the window. Reads also sweep
before projection. Only an unsalted SHA-256 fingerprint of the full recorded
answer (choice, id, decoded enc and ciphertext bytes, length-prefixed) remains
in the answer row, preserving exact retries after release. Neither the
fingerprint nor the encrypted payload is copied to the card record or change
log. See [real-handler samples](../../test-vectors/sealed-text-v1/README.md).
