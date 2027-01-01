# Phone consent contract, v2

Version 2 includes the [v1 interface](consent-phone-v1.md) unchanged for existing
kinds, plus `tool_permission`, `macos_permission` and the feature-gated
`secret_use` kind described below. It is a new version rather
than claiming additive compatibility: these kinds have no lifetime
fields, and late same-choice answers conflict. Clients pinned to v1 must not
render unknown kinds as ordinary expiring approvals. A *Fonso*, here and in texts for
people, is the long-lived AI agent that a person works with. The shared
[served vectors](../../test-vectors/tool-permission-v1.1/README.md) pin both phone
and requester bytes. The [requester v2 contract](consent-requester-v2.md) specifies
admission, identity, state machine and core notices.

The `manifest_binding` kind existed through 0.84.0 and is refused as unknown from 0.85.0 on.

Package and flow-install get/list cards also support the optional plain-text
[`explanation` and `changes` objects](consent-card-explanations-v1.md), including
core-supplied labels. Omitted members stay omitted; push notices carry neither.
The linked contract includes caps, character rules and shared desktop samples.

`secret_use` has a hard deadline: both allow and decline are refused at or after
the earliest statement expiry, even if the same choice was already recorded.
Late-answer rules never extend a vault request's lifetime.

Generic consent also admits worker sessions without their own agent id, as
specified below. Cards raised by other sessions and existing served vectors
remain unchanged.

## Quick sessions (0.46.0)

Tool-permission cards filed by a daemon-stamped `head` without an `agent_id`
offer only Allow once and Don't allow. Sandbox-escape cards from such a session
offer only Run once and Don't run, with no `always_programs` or worktree checkbox,
even on clients that declare `sandbox-escape-always`. List, get, watch and answer
replies show the same restriction. An answer selecting an omitted lasting
choice returns `ok: false` and `code: "elicitation_choice_not_offered"`; the card
stays pending. Generic consent, signed grant cards and vault statement approvals
are unchanged. See the [served samples](../../test-vectors/session-cards-v1/README.md).

`subject.label` of both kinds is `Quick session`, or `Quick session in project Garden`
when the session has a project. Before 0.78.0, a sandbox-escape card of a session
without a project had the bare `reserved:aft` there.

## What an app may ignore (0.72.0)

Phones are updated late, so an app will meet cards that are newer than itself.
It may ignore a card member or an option member that it doesn't know and still
offer every choice it was served:

- **Whatever changes what a choice allows depends on a client feature.** An app
  that didn't declare the feature doesn't get the card, gets it without that
  choice, or gets a settings card that names the hidden part in
  `other_sections`, which it can only decline. This holds at any depth, also in
  `transientPreview` and the `consent.preview_open` reply, and for a new value of
  a known member, such as an option's `effect` or `group`.
- **An app offers only Decline** for an unknown `kind` and for a card with an
  option whose `effect` it doesn't know.
- **What an app signs, it must read in full.** In a grant record, a vault
  statement or a settings plan, an unknown member leaves only Decline. A member
  beside the plan isn't signed. An app that doesn't know `fieldTexts`,
  `fieldDirections`, `changedBy`, `answerNote` or `declineDoes` may ignore it.
- **Compare data, never wording.** Beside signed content, a card repeats it for
  people: `title`, `prompt`, `facts`, `lines`, a permission's `card` and the rows of an
  automation's install card. Another version may word or order these differently, so
  don't refuse a card because they differ from the text that the app makes itself.
  Draw your own reading of the signed content. Data with one form, such as a
  digest, an ID or `expiresAtMs`, still has to agree with it where this contract says so.
- [`words`](#the-facts-of-a-cards-texts-0890) can be ignored. The English text is complete.

**You can send your whole `clientFeatures` list with every call.** Approvals ignores the
names that a card doesn't need and those that it doesn't know. Some kinds of cards
refuse an answer with a member that they don't take, for example `grantSignature` on a
saved-key card. A name in this list never does that. Name only what your app can do: on
a card that a feature is about, its name can change the form of the answer. With
`option-grant`, for example, an answer that gives a shared permission has to be signed.

Four members predate this rule and go to every app. An app must know them:

| Member | If an app ignores it |
|---|---|
| `requirePresence`, `cardPicks`, `inputs` | Cingulate refuses the approval. |
| `appliesTo` | Nothing refuses the approval, but the page names one computer although the approval counts for all of them. |

**An answer belongs to the content that its `elicitationId` had on the screen.**
Changed content gets a new card with a new id; the old card becomes `withdrawn`,
and an answer to it returns `conflict`. The one exception is a card with
[`signIn`](#sign-in-button-0740) (0.74.0): its `title`, `prompt`, `facts` and
`signIn` can change under the same id. None of its answers allows anything, so
nobody can say yes to a text that they haven't read. Otherwise only these change
under the same id:

- `expiresAtMs`, `blockUntilMs`, `servedAtMs`, `noAnswer`, displayed names and
  [`target.id`](#the-picture-of-a-service-0780) (0.78.0)
- `requirePresence`: without the check, the approval is refused
- `signing` of a permission (0.80.0): a tap that is no longer enough is refused, see
  [Signing with a tap](#signing-with-a-tap-0800)
- `cardPicks`: an answer with the old `picksDigest` is refused with
  `elicitation_card_changed`
- a settings card that asks again: see `round` and `expectedRound` under
  [Config-plan approvals](#config-plan-approvals-0210). Other kinds have no
  rounds and ignore `expectedRound`. Before 0.76.0 permission cards and vault
  cards refused an answer that carried it, so leave it out for those.
- `fieldTexts` and `fieldDirections` on a settings card (0.78.0): other words for the
  same plan, which is what the person signs
- `changedBy`, `answerNote` and the option labels supplied with the note on a
  settings card (0.89.0): added if the card didn't have them before
- `declineDoes` on a settings card: added if the card didn't have it before
- `unverified` on a settings card, when an earlier approval of the same plan
  couldn't be verified (0.76.0); `round` stays as it is

The [phone samples](../../test-vectors/phone-ordinary-cards-v1/README.md) show
every answer to the cards that a phone doesn't sign.

## The computer's time (0.72.0)

A card ends at `expiresAtMs` by the computer's clock, and a phone's clock can be
minutes off. When `capabilities.provides` contains `served-time/v1`, an app that
declares `served-time` in `clientFeatures` gets `servedAtMs` on every card: the
computer's clock, in Unix milliseconds, when the reply was built. This covers the
cards of `consent.list_pending` and `consent.get`, the `card` of a `changed` watch
item, and the `elicitation` in a `consent.answer` reply, for every kind and state.

- **Time left** is `expiresAtMs - servedAtMs`, minus the time that a clock nobody
  can set has counted since the app **sent** the request, or since a watch item
  arrived. Counting from the sending keeps the way through the network from
  adding time that isn't there.
- The computer still decides by its own clock when the answer arrives.
- Leave `servedAtMs` out when comparing two reads of a card.
- The time itself never changes a list's `revision`; declaring the feature does.

Without the feature, replies are unchanged. A filing module's own reads never carry
it. See the [served samples](../../test-vectors/served-time-v1/README.md).

## The facts of a card's texts (0.89.0)

Cards and lists can carry an optional `words` object beside the English text.
No client feature is needed. The keys inside `words` keep their filing names,
including `local_label` and `item_noun`, not camelCase. The
[requester contract](consent-requester-v2.md#the-facts-of-a-cards-texts-0890)
describes the text forms. A phrase without `module` belongs to the module that filed
the card, which is `requesterLabel` without `reserved:`. Hidden choices and fields leave no entry behind. If an
app gets a choice's local label as `label`, it gets the facts of that local label
as `label` too.

Approvals adds `words` for apps on `tool_permission`, `macos_permission` and
`sandbox_escape` cards when it can describe every text. Its phrases have
`"module": "cingulate"`. The words for `commandNote` are under `command_note`
and appear only when the note does. They can be a phrase of the service that filed the
card (0.94.0), then without `module` or with its own. Show a card without `words` in English,
including when the service that filed it didn't describe its own texts.

Since 0.90.0, the question of a worker without a name of its own has a code that begins
with `a_worker_`, with its lead's display name in `lead`. Changed permission-card wording uses
new phrase codes; unchanged wording keeps its codes. The current definitions
are in `ck-cingulate --causes`.

Show **the whole card in the person's language, or the whole card in English**.
Never mix languages in the card or substitute a general sentence. Use the English
if any phrase or value can't be read in the person's language. Mark it as English
for screen readers. A name, command or other text marked `as_written` is shown as
it stands, set apart. The frame around the card can stay in the person's language.

An app decides by `id` and `effect`, never by `words`. What a yes allows is in the
values. Other `words` under a `dedup_key` make a new card. Where a text can change under the same id
(`noAnswer`, picks with a new digest, the texts of a sign-in card), its words change
with it.

## Structured flow-card content

Since ck-cingulate 0.25.3, `package` and `flow_install` cards may also carry
`warnings`, `comparison` and `capabilities` on phone and desktop list/get/answer
records and changed-card watch items. Their names and nested keys are unchanged
on every projection. Absent members are omitted, never null; pointer and
settlement notices do not carry them. Package lists keep these members even
when script and manifest bodies are omitted.

All strings are nonempty plain text with these UTF-8 byte bounds:

| Member | Shape and bounds |
|---|---|
| `warnings` | 1–4 strings, each 1–300 bytes |
| `comparison` | `{against, note?, rows}`: `against` 1–120 bytes, `note` 1–1,200 bytes, 1–24 rows |
| Comparison row | `{label, change, before?, after?}`: `label` 1–64 bytes, `change` 1–32 bytes, `before` and `after` each 1–1,200 bytes |
| `capabilities` | `{rows}`: 1–24 rows of `{label, value}`, `label` 1–64 bytes, `value` 1–1,200 bytes |

All object member sets are closed. `change` permits only lowercase ASCII letters
and underscores, but the token set is open. `changed` requires `after` and
optionally includes `before`; `added` requires `after` without `before`;
`removed` requires `before` without `after`. Unknown values require at least
one of `before`/`after`: readers draw unknown change values as plain rows.
Warnings, `against`, row labels and `change` reject all C0/C1 controls, including
newline. `note`, `before`, `after` and capability `value` permit newline but no
other C0/C1 controls, like author text. Limits are byte counts, not character
counts. Invalid shapes, nulls, bounds or change rules are refused with fixed
`elicitation_invalid_request` messages. Other kinds refuse these members;
`secret_use` and `config_plan` do so before normalization.

Draw warnings immediately below the question. Comparison rows can show the old
value struck through followed by the new value; a changed row without `before`
shows only its new value. Capability rows describe new installs. All words come
from the producer; render plain text rather than interpreting markup or treating
claims as verified. Readers without support keep showing `changes`. Producers
retain that fallback until the new readers ship.

These members are stored unchanged as card content, including for deduplication:
changed content replaces a matching pending `dedup_key`, identical content
refreshes it. The [requester contract](consent-requester-v1.md#optional-structured-flow-card-content)
and [served samples](../../test-vectors/flow-card-structure-v1/README.md) cover the
same data on requester, phone and desktop surfaces.

### Who asked for an automation (0.77.0)

`flowInstall.author` is Automations' own word for who asked for the install:
`{scope, agent_id?}`. `agent_id` is there only when Automations verified that a Fonso
asked. Use it to show that Fonso's name and picture, and to place the card in its chat.

Approvals passes `author` on as Automations files it and doesn't verify it; what the
connection proves is in `subject`. So never let `author` decide whether the card can be
approved, or what the person is asked. Without `agent_id`, show the card in the list of
approvals alone.

Filers: `author` is part of the card's content. If you repeat a filing whose card was
filed without `agent_id`, leave it out again; otherwise a new card takes its place.

## Identity and visibility

Federated generic-consent cards carry `subject.federated` (nested protocol keys
unchanged), no local agent id, and a computer-first `prompt` built by Cingulate.
Render that prompt and label as supplied; do not resolve the remote ids as local
agents. The exact claim wording, paired-computer fact, run single-use behavior
and route-independent lifecycle are in
[federated consent carriers](consent-requester-v2.md#federated-consent-carriers).
The default operator rule accepts a daemon-stamped `operator_app` desktop route
or `reserved:callosum` with a daemon-stamped `fed-phone:` (phone) or `fed-app:`
(paired Alfonso Desktop) harness. Under a federated scope, the daemon-stamped
peer class must be `phone` or `app`; the harness does not grant operator
authority. No body field establishes authority.

A paired desktop can list, watch, fetch, and answer cards like a paired phone.
The Connected Devices declaration admits `app` to those consent operations and
to permissions inventory and revocation, but not to `presence.report`.

For statement cards, the paired desktop declares the same `clientFeatures` as
the phone, and only declares a feature once it can render and sign that kind's
statement. List, watch, get and answer all enforce the feature:

| Kind | Feature |
|---|---|
| Secret use and secret-bearing flow installs | `secret-use-approval`, plus `secret-sign-in` to allow [signing in with a saved login](#signing-in-with-a-saved-login-0870) and `secret-hour` to allow a worker's card with [an hour from the yes](#an-hour-from-the-yes-0870) |
| Grant card with [an hour from the yes](#a-permission-for-an-hour-from-the-yes-0920) | the features of the grant card, plus `grant-hour` to allow it |
| Config plan | `config-plan`, plus `config-plan-files` to receive and approve [settings files, a safety level or replaced settings](#settings-files-safety-level-and-replaced-settings-0700) |
| Vault access | `vault-access-approval` |
| Vault recovery passkey | `vault-recovery-passkey` |
| Recovery key for another computer | `vault-recovery-transfer` and `served-time` |

**Name everything you can show in every `consent.list_pending` and
`consent.watch_pending`.** Only from these two calls does Approvals learn what your app
can show, and the last one counts: a call that names less, or nothing, replaces what the
same device named before. Other calls, for example a `consent.get` with a single feature
for one page, don't count. A module that has a newer kind of card may ask whether all the
person's apps that read the open cards in the last 30 days name its feature
([`consent.app_features`](consent-requester-v2.md)). While one doesn't, all of them get the
older kind. So also name a feature on a device that can show such a card and can't approve it, for
example a simulator. (0.78.0)

App routes do not need a production-build stamp. Connected Devices proves the
desktop's key during registration; the vault and Connected Devices keep their
existing signature checks. Cingulate does not verify statement signatures. The
phone's production-build checks and the separate trusted local desktop rules
are unchanged.

Permission asks appear in `consent.list_pending` **only** while in `pending:user`, projected
as `state: "pending"`. Phone `consent.get` continues to serve a permission ask
after settlement if its durable surface history includes the user leg. A worker's
ask that never reached the user leg refuses `elicitation_not_found`, both before
and after settlement. Removing a card from pending lists does not hide its final
phone get projection. Existing generic consent kinds follow the v1 rule: phone get
continues to return a settled card after requester acknowledgment until the
24-hour retention prune removes its payload.

A plain local `Direct` route cannot list, fetch, watch or answer operator cards;
see the [unstamped desktop refusals](../../test-vectors/desktop-trust-required-v1/).
It retains requester operations: `consent.get` with `elicitation_id` still
returns the requester projection subject to its ownership checks, while the
operator form with `elicitationId` is refused.

## Generic consent raised by a worker

Generic `kind: "consent"` cards raised by a daemon-stamped worker without its own
agent id have the live parent head's agent as `subject`. Phone projections add
`subject.viaWorker: true`; the flag is omitted, not false, when not set. The
phone shows the lead agent's name from `subject.label` and indicates that a
worker asked. Cingulate only serves card data; the phone client renders the
consent UI. The stamped worker remains the requesting session; answering a
detached card notifies that worker, not its
head. These cards appear in the ordinary pending list, have a fail-closed expiry,
and accept an operator's answer without first asking the head to answer. Settled
cards retain the ordinary get and same-choice answer recovery behavior specified
in [v1](consent-phone-v1.md). Request, requester get, phone list/get and
outcome bytes are pinned in the
[generic-consent v2 corpus](../../test-vectors/consent-requester-v2/README.md).

## Permission card shape

Top-level phone keys are camelCase, nested payloads retain their spellings.
There is no `request` wrapper. Common permission fields:

- `elicitationId` (`acc_` opaque id), `kind`, `createdAtMs`, `state`,
  `requesterLabel: "reserved:aft"`;
- optional `requesterName`, the human-readable name of a recognized requester
  principal (`Agent Foundational Toolkit` for permission asks). It is omitted for `direct` or unknown
  principals; the raw `requesterLabel` is unchanged and is never used as a fallback;
- `asker: {scope_ref, scope_epoch, agent_id?}`, worker-only `head` of the same
  shape; these are daemon facts, not body identity;
- `options` using v1 `{id,label,effect}`; labels are human-readable and callers
  must submit ids, not labels or effects;
- `blockUntilMs` only while a requester wait is active; this is a wait bound, not
  expiry and never approval;
- `escalationNote` on an escalated card, if the head supplied one.

Tool cards carry `callKey`, `tool`, `operation`, `paths`, optional `command`,
`reason`, `argsHash`, optional `schemaPin`, `pattern`, worker-only `headPolicy`.
Display these as untrusted data. A path in `paths` or `sandboxEscape` can have
either form, `/Users/zoe/report.txt` or `C:\Users\zoe\report.txt` (on a network
share `\\server\share\folder\a.txt`), whatever system the app runs on; in the
second form `\` separates its parts (0.76.0,
[samples](../../test-vectors/windows-paths-v1/README.md)). Cingulate sets the short `title` to
"Worker permission" for a stamped worker scope, "Session permission" for a
quick session, and "Fonso permission" otherwise. The `prompt` headline uses the
asker's display name when available. Since 0.90.0, an unnamed worker with a known
lead appears as "One of Cedar's workers". Otherwise the prompt says "A quick session"
for a quick session or "A Fonso". The provider's `requesterName`
is not a stand-in for the asker's name. A supplied escalation note appears under
"Fonso's note". Since 0.76.0 `subject.label` names the project of the asking
session, as on other cards: "Cedar in project Garden". Tool cards have no `target`
or expiry field.
`options` include `allow_once` (effect `grant`) and `deny` (effect `decline`). The
default is `deny`, never auto-submitted. Show the served labels: "Allow once" and
"Don't allow". Since 0.90.0, cards for a command or a request with no paths offer
only these two choices, as quick sessions already do. An `allow_scope` answer to
one of these cards returns `elicitation_choice_not_offered` and leaves it pending.

Other tool cards also offer `allow_scope` (effect `grant`). The label says what
it covers and until when. A main agent's label begins "Always allow"; a worker's
begins "Until this worker ends, allow". A folder tree is "reading everything in"
or "changes to everything in" the folder. For a file named in `paths` the label
names the file path. The path is shown whole up to 48 characters; longer paths
keep the first and last parts, and the last part loses its middle if longer than
40 characters. A “Covers” row spells out shortened coverage and other patterns.
Phone cards never offer `escalate`. Grants apply to `asker` only, including an
escalated worker.

Since 0.98.0, the prompt for one path names the last part, uncut, and the “Folder” row shows
its parent. A root is shown whole in the prompt with no parent row. For several
paths, “Files and folders” lists each path, one per line. A command still shows
its command and working folder. There is no “Action” row. A filed reason with
code `permission_read_tree`, `permission_read_file`, `permission_write_tree`
or `permission_write_file` only repeats the lasting answer and is not shown.

An optional `home` is the absolute home folder on the computer that filed the
card. In display text (including `words` values), `~/` stands for that folder
followed by `/`; the home folder itself is not abbreviated. `paths` are absolute
and `paths`, `pattern` and `command` stay as filed. To check that everything a
yes allows is said, count a path as said when it appears whole, when it appears
with `~/` in place of `home` and its separator, or when the prompt names its
last part and the “Folder” row gives its parent. Use the full path in “Covers”
when a button path was shortened. Compare other patterns to the text of the
“Covers” row; `*` and `**` count as said when that row has the phrase `everything`
(English: “Everything”).

Since 0.98.0, with `folder-choice` in `clientFeatures`, a tool card filed with folder choices
includes one lasting option per folder, narrowest first between `allow_once`
and `deny`. Its `folder` is the full absolute folder (no `/**` or `\**` suffix).
Display the path parts without altering their order or letting hidden characters
change the display. Only folders of offered options may be chosen. `allow_scope`
is the suggested folder and is selected when the card appears; `suggestedIs`
may be `project` or `folder` to say what it represents. Other ids are
`allow_scope_N`, where `N` is the 1-based position in the offered folders. The
suggested folder's number is skipped. Use `folder` to check and show coverage in
full even if an option label is shortened. A pending card with these options
has no “Covers” row. The original `pattern` still names the suggested coverage.
Only offered folders can be selected; grey out the home folder and any other
parts that are not offered. Selecting a folder does not answer the card.

Declare `folder-choice` on each list, get, watch and answer. The list revision
includes `:folder-choice` when declared. Without the feature the pending card
offers only the suggested lasting answer, using its ordinary label and facts.
A permission get or answer does not enable the feature from a malformed list.
Send the selected id as `choiceId`. A numbered id is refused with
`elicitation_choice_not_offered` if the feature is missing or that id was not
offered. It leaves the pending card unanswered. After a person answers a card
with folder choices, every app gets only the selected option, including its
label, and the exact `answeredChoiceId` even if it is numbered. An app that
does not declare the feature does not get the `folder` member. The card's
default is always `deny`, even when the app highlights the suggested folder.
See [served samples](../../test-vectors/folder-choice-v1/README.md).

Informational macOS cards carry `folder`, `program`, `steps`, `options: []` and
no default. Render the program/folder and System Settings instructions, not an
approve button. AFT closes the card with withdrawal when access works again.

There are no `expiresAtMs`, `expiresInMs`, `onExpiry` or timeout outcome fields.
Phone lists keep the same 3 MiB page budget, package-body omission and revision
protocol as v1. Permission cards need no large-body omission: a card of any kind
is at most 2 MiB when it is filed (0.76.0), so it fits a page. A larger one that an
older version accepted is left out of the list. All pending cards,
including permission asks and generic cards with or without deadlines, sort
oldest first by creation time, then lexicographic id. Continuations are JSON
objects `{created_at_ms, elicitation_id}`. Copy them unchanged, including unknown
keys; never derive timeouts from them. The old expiry-keyed object is accepted
on input for one release as specified in v1. Polling revisions account for
permission state changes and active waits.

## Answering

Phone params remain `{elicitationId, choiceId, note?}`. `note` on permission asks
is an optional single-line string of at most 160 characters. Unknown unrelated
params do not create authority. Accepted user answers require `pending:user`.

While an escalated `tool_permission` ask waits for the user, its recorded escalating
head may deny it through the core relay, with an optional note under the existing
limits, only when agent id, scope ref and epoch match the accepted escalation
attempt. Missing escalator identity refuses conservatively; a head cannot grant
after escalating. This settles as `deny` / `access_declined`, with `answeredBy: "head"`
and the usual `settled` notice and ordered answer-attempt audit, wakes the
worker and removes the card from pending lists. Whichever of the user answer and
head deny settles first wins; the other gets the existing `conflict` reply. Generic
consent and informational macOS cards are unchanged.

| Attempt | Result |
|---|---|
| Valid user-leg tool answer | `{ok:true, alreadyAnswered:false, elicitation:Card}`. |
| Head leg | `{ok:false, code:"access_wrong_leg"}`; no state change or hidden card body. |
| Already terminal, even the same choice | `{ok:false, code:"conflict", elicitation:Card}` with the first outcome. |
| Invalid answer or any answer on an informational card | `{ok:false, code:"elicitation_invalid_choice", elicitation:Card}`. |
| Unknown id | `{ok:false, code:"not_found"}`. |
| Non-phone caller | Transport refusal `elicitation_operator_required` (except `reserved:prefrontal` relays, whose parent identity and leg are checked separately). |

**An app hears of its own answer twice, in either order.** As soon as an answer is
stored, the card leaves `consent.list_pending` and `consent.watch_pending` sends its
`changed` item. That can arrive before the reply to `consent.answer`. While its own
answer is under way, an app therefore waits for the reply and doesn't say that the card
was answered elsewhere. `answeredDevice` and `answeredSurface` of the settled card, also
in `consent.get`, tell whose answer it was.

A terminal phone projection keeps `outcome`, `answeredBy: "user" | "head"` when
answered, `answeredAtMs`, and optional `note`. Explicit denial adds
`code: "access_declined"`; refused records retain their named `access_*` outcome
and code. For an ask that was presented to the user:

- A user answer projects `state: "answered"`, with top-level `answeredChoiceId`
  equal to the chosen option id (`allow_once`, `allow_scope`, or `deny`) and
  `answeredAtMs`. The three options remain exactly as on the pending card.
- Any non-user ending, including worker or scope-owner withdrawal, head-scope
  termination, or the escalating head's denial, projects `state: "withdrawn"`
  without `answeredChoiceId`. Tool options remain present; informational macOS
  cards keep their empty options. The projection does not attribute a head's
  denial to the user.

Permission asks have no timer or expiry-like settlement path, so they never
project `expired`. These phone-only mappings do not change stored, requester,
core, or head states or first-answer-wins. If an answer reply is lost, phone
`consent.get` retrieves the same committed final card; it does not re-answer it.
Never infer a grant from elapsed time, missing cards, a failed get, or a transport
error. V1 answer recovery/retention remains valid for the existing kinds.

Answers are attributed for audit. When the answer arrives on a fed route (the
daemon-stamped principal is `reserved:callosum` and the harness is
`fed-<class>:<fingerprint>`, where the class is `phone`, `app`, `sim`, `computer` or the
older `mac`, with a 32-character lowercase hex fingerprint), an accepted
generic-card answer records that
fingerprint as `answeredDevice`, and a permission ask records it on its stored
answer attempt. The fingerprint is never taken from answer params, and it is an
audit record only: whether the caller may answer is decided separately, by the
operator route rules above.

An accepted ordinary local desktop answer adds `answeredSurface: "operator_app"` to
the card (`answered_surface` in requester and outcome records). It is optional
and omitted for phone and development-local answers, including historical
records. A paired desktop records `answeredDevice`, not `answeredSurface`.
Permission answer attempts retain `surface: "user"` and final
`answered_by: "user"`, with optional audit provenance `via: "operator_app"`.
These fields come only from the daemon's bind stamp, never from answer params.

### Closed because the person stopped the Fonso (0.100.0)

A person stops a Fonso while its request is open. The card becomes `withdrawn` and carries
`withdrawnReason: "person_stopped"`, on every kind of card and permission ask. Say "You
stopped this." in place of the ordinary text for a withdrawn request. Nothing was allowed,
and an answer that comes later is refused as on every closed card.

The word only says why the card is gone. Treat a word that you don't know like a missing one.
On a card with a signed statement it stands beside the statement and isn't signed. See the
[samples](../../test-vectors/consent-person-stopped-v1/README.md).

### Waiting for a report (0.101.0)

After a yes, an app can say that it's waiting for the Fonso to act. Say so only while the
card carries `awaitsExecutionUntilMs` and that time isn't over, counted from
`servedAtMs` as for [the time left on a card](#the-computers-time-0720). Approvals sends it after a yes on the cards
whose service reports what became of it, half an hour after the answer. Once a report is
there, the member is gone and `execution` says what happened. When the time runs out, the
member stays and no item comes on the watch, so the app ends the sentence itself.

Without the member, or after that time, say that it was allowed and nothing more. Most
services never report, and a report can get lost; neither means that nothing happened. See
the [samples](../../test-vectors/consent-awaits-execution-v1/README.md).

### No-answer display text (0.40.0)

On any card, operator `consent.get`, `consent.list_pending` and
`consent.watch_pending` changed items can include `noAnswer`, the plain text filed
as [`no_answer`](consent-requester-v2.md#no-answer-display-text-0400). On the four
ordinary kinds its [hidden characters](consent-requester-v2.md#hidden-characters-in-card-text-0700)
are replaced.
Phone and desktop render it in place of the “If you don't answer” default
line. If `noAnswer` is absent, keep the existing default line wherever the
card would normally show it. This text never selects a choice or changes what
the card does when it expires. See the
[served samples](../../test-vectors/consent-card-no-answer-v1/README.md).

### Which computers a card applies to (0.41.0)

On any card, operator `consent.get`, `consent.list_pending` and
`consent.watch_pending` changed items can include `appliesTo`, the unmodified
token filed as [`applies_to`](consent-requester-v2.md#which-computers-a-card-applies-to-0410).
Phone and desktop name the filing computer on every card unless `appliesTo`
is `every_computer`, which means allowing the card changes every computer in
the person's fleet. Name it beside a Fonso's name, too: that Fonso can work on
another computer than the one whose folder or command the card is about, and the
card's texts name at most the Fonso's computer. Since 0.72.0 `every_computer` is
the only value, and it never changes on an open card. Never infer which computers
a card applies to from `scope`. The field is omitted when absent
and changes no default, settlement, expiry or presence rule. See the
[served samples](../../test-vectors/consent-card-applies-to-v1/README.md).

<a id="card-picks-and-the-persons-check-0340"></a>

### The picture of a service (0.78.0)

When `capabilities.provides` contains `card-target-id/v1`, `target` can have a third
member beside `kind` and `label`: `id`, the full catalog name of the plugin or
service that the card is about, such as `@example/plugin-mail`. It is 1 to 214
visible ASCII characters without spaces. Use it only to find the picture. The
publisher is part of the name because a short name isn't unique: with it alone, an
app could show one publisher's logo on another's card. The requester wrote `id`, as
it wrote `label`, so neither proves who asks. Without `id`, or when the catalog
doesn't know it, show the card as before.

### Card picks and "Verify it's you" (0.34.0)

Only generic consent cards may carry [picks](consent-requester-v2.md#card-picks-and-verify-its-you-0340).
Since 0.35.0, [every kind can require "Verify it's you"](consent-requester-v2.md#verify-its-you-on-any-card-0350)
on approval. Phone and desktop reads add, only when the card has them:

- `requirePresence: true`;
- `cardPicks: {sections: [{key, kind, label, itemNoun?, providerModule?, reads?, min, max, options: [{id, label}]}]}`;
- `picksDigest`, the requester's digest, as an opaque string.

(0.89.0) An option can also have `name`, `detail`, `in`, `staysOut: true` and `more`, when a list has
[two layers](consent-requester-v2.md#two-layers-in-a-pick-list-0890), for example mail accounts
and their mailboxes. An app that draws the layers shows `name` instead of `label`, and the
options with `in` under the one that they name. A tick on the outer option stands for all
of them, now and later, except those with `staysOut`. It sends the ticked outer option,
plus ticked ones with `staysOut`, and never the ones that the outer option covers. `more` is
the number of options in it that aren't in the list; only the outer option includes them. `min` and
`max` count the ids that are sent. An app that doesn't draw them shows the flat list by `label`.

Draw every label as plain text. Pick nothing in advance, and keep Approve disabled
until every section holds between `min` and `max` picks. When a section needs a
choice, use its `itemNoun` (added in 0.39.0) for `Choose at least one <itemNoun>
first` or fall back to the section label if the noun is absent. Decline needs no
picks and no "Verify it's you".

An answer that picks a non-decline option (on generic consent, effect `grant`)
adds, on a card with picks:

- `selections`: `{<section key>: [<option id>, ...]}`, one entry for every section;
- `picksDigest`: the served value, echoed exactly as received. Never compute it.

"Verify it's you" on a `requirePresence` card:

- **Trusted local desktop.** Send the answer only; the app runs no check of its own. Cingulate
  asks the daemon for "Verify it's you" (Touch ID or the password, Windows Hello,
  polkit) while the answer call is open, so the call waits for the person.
  **(0.51.0)** See the [local Desktop sandbox-escape rule](#local-desktop-sandbox-escape-verify-its-you-0510)
  for capability detection and when to show the "Verify it's you" hint.
- **Phone.** Run "Verify it's you" (Face ID or the device passcode) before sending,
  then add `userPresence: "verified"`. Only a route the daemon stamps
  `peer_build: "production"` counts, so simulator and development builds cannot
  approve these cards. Omit `userPresence` on other cards.
- **Paired desktop.** Send the answer without `userPresence`; a self-reported
  `"verified"` does not count. Cingulate asks the daemon for `operator.confirm`
  on the answering route, using the card title as the summary. Two kinds have a
  fixed summary instead, the same as on the local Desktop (0.76.0): a
  `sandbox_escape` card "Run the command shown in Alfonso once, outside the
  sandbox" or, for the lasting choice, "Always allow the programs shown in Alfonso
  for this project, outside the sandbox"; a permission ask "Approve the request
  shown in Alfonso". Connected
  Devices asks for "Verify it's you" (Touch ID or Windows Hello) on that
  desktop. Only `confirmed` permits approval. A decline, a timeout or an
  unavailable "Verify it's you" (including a desktop with no proven key) leaves the card
  pending while it is still live. The user can retry or decline the card.

These refusals record nothing and return the current card, which stays pending:

| Code | Meaning |
|---|---|
| `elicitation_card_changed` | The echoed digest isn't the card's. The requester refreshed the picks; draw the returned card again and keep the picks that still exist. |
| `elicitation_pick_invalid` | A section's picks are wrong (an unknown id, a duplicate, or a count outside `min`–`max`). The message is `{"section": "<key>"}`. |
| `elicitation_presence_required` | "Verify it's you" was declined, timed out, or was unavailable or missing, or the phone build is not a release build. |

A settled card keeps its `picksDigest` and adds the recorded `selections` and
`presence: "verified"` when they were recorded.

### Everyday cards (0.77.0)

A module can mark a card as an everyday one, and the person's setting in Approvals
decides whether allowing it needs "Verify it's you". Cingulate advertises
`card-check-setting/v1`. An app needs nothing new for it: such a card carries
`requirePresence: true` exactly while the check is needed, and every rule above
applies. (Only a [sandbox-escape card on a paired desktop](#sandbox-escape-approvals-0280)
says `false` when it isn't.) The mark itself is never served to an app.

The setting can change while a card is open. The list's `revision` then moves on, and
`consent.watch_pending` sends a `changed` item for every open everyday card. No push
comes for that. An answer that was given before the app heard of it
returns `elicitation_presence_required` with the current card, which stays pending. Draw
that card again and ask the person for the check. A `userPresence: "verified"` that
turned out not to be needed does no harm. A settled card keeps `requirePresence` as it
was when it was answered.

Apps can't ask Approvals for the setting. They show and change it on the settings
page, like the settings of every module. See the
[filer contract](consent-requester-v2.md#everyday-cards-0770) and the
[served samples](../../test-vectors/card-check-setting-v1/README.md).

## Why something failed

Some errors include a `detail.causes` list. The outer `code` and English `message` are unchanged. Apps can
use the cause's `code` to explain the problem in the person's language, or its `group` for a general explanation
if the app doesn't know the code yet. Keep the English message for troubleshooting. A refusal without a cause
has no `detail`. A successful reply that says an answer or a permission was refused does not gain any fields.

| Code | Group | When it is used |
|---|---|---|
| `app_too_old` | `update` | The app did not declare a feature it needs for this call. |
| `approvals_unavailable` | `disk` | Approvals can't use its database, so nothing can be approved. The next cause says why. |
| `modules_unknown` | `wait` | Approvals could not get the module list it needs for Permissions. |
| `not_verified` | `permission` | The check that it was you did not complete, so history deletion never started (`started: "no"`). |
| `permission_too_large` | `limit` | One permission is too long to be confirmed, or it took the place of too many earlier ones. Removing it and allowing it again helps. |
| `settings_unreadable` | `settings` | Approvals cannot read its settings. Only in its health report. |
| `too_many_permissions` | `limit` | The selected permissions are too large to prepare together. |

`approvals_unavailable` always has a second cause, the reason. It comes from the list of the library
`cortexkit-store`, which is the same for the databases of all parts: `database_damaged`, `database_foreign`,
`database_in_use`, `database_newer`, `database_unavailable`, `disk_full` and others. Such an entry has
`"module": "cortexkit-store"`, and its value `module` says whose database it is. CortexKit's apps
have the words of each list under the name of its owner, here `cortexkit-store`.

The health report (`health.check`) has `causes` beside `summary`, with every reason that holds and the worst one
first. The findings of `ck doctor` have causes, too: these of the library, and from Approvals' own list
`database_open_to_others`, `never_started`, `permissions_expired` and `removals_waiting`.

`ck-cingulate --causes` prints the same `causes-cingulate.json` list that ships with the release.
Its `phrases` are those of the [cards that Approvals writes itself](#the-facts-of-a-cards-texts-0890).

## consent.watch_pending

`consent.watch_pending` replaces polling `consent.list_pending`. It is a
management `query` that the manifest declares with watch delivery
(`operation_delivery: {"consent.watch_pending": "watch"}`), so Callosum relays
it as a subscription: the request stays open and each change arrives as one
stream item. Served bytes are pinned in the
[watch corpus](../../test-vectors/consent-watch-pending-v1/README.md).

**Admission** is exactly that of `consent.list_pending`: an open store
(`consent_unavailable` otherwise), then a stamped operator route
(`elicitation_operator_required` for every other caller, including Callosum's
Mac and simulator routes), then a well-formed `clientFeatures`. Called as an
ordinary unary request, it is refused after that admission with
`elicitation_invalid_request`. While ck-cingulate is stopping, a new watch is
refused `consent_unavailable`. At most 16 watches are open per process; one more
is refused `watch_capacity` (`at most 16 watches may be open`).

**Request** params are `{cursor?, clientFeatures?}`. `clientFeatures` has the
same meaning as on `consent.list_pending` and `consent.get`.

**Items** are JSON objects, each at most 192 KiB encoded:

| Item | When |
|---|---|
| `{"type":"reread"}` | First item when the request has no usable cursor; also replaces an item that would exceed 192 KiB, and closes a watch whose reader fell too far behind. The phone reads `consent.list_pending` once. |
| `{"type":"changed","cursor":C,"card":Card}` | A phone-visible card was created, answered, withdrawn, expired or settled (an execution report), or a permission ask changed. `card` is byte for byte the phone `consent.get` projection of that card with the watch's `clientFeatures`, package bodies included; only `servedAtMs` has its own time. |
| `{"type":"removed","cursor":C,"elicitation_id":Id}` | The card is no longer readable by phone `consent.get`: retention pruned it, it is a permission ask that never reached the user, or a newer version stored it and this one can't read it. |

There is no snapshot message. A usable cursor is one that this store's change log
still contains, or the newest one it has removed. Any other cursor gets `reread` as
the first item and is not an error: a missing, malformed, foreign or too old one,
and one from after a backup that was restored since, whose change the store no longer
knows.

**Cursor** `C` is an object `{"instance": String, "version": Integer}`. The
phone stores the cursor of the last item it applied and echoes it back
unchanged; it must not construct or interpret it. `instance` names the store
file, and `version` increases with every item, with gaps of any size, so applying
an item twice is
harmless: keep, per card, the item with the highest version. A watch opened
with a usable cursor replays every card that changed after it, one item per
card at that card's latest change, in version order, and then continues live.
Every change committed after the watch read its starting position is streamed,
and the phone's list read follows the `reread` item, so no change falls
between the two.

**Ending.** The stream ends cleanly (StreamEnd, no error) when the caller
unsubscribes, the route closes, or ck-cingulate starts draining or loses its
daemon connection; none of these sends a final item, and after a restart the
phone's last cursor still replays. Refusals come only before the first item.
Once an item has been sent, an internal error such as a store failure
ends the stream with a final `reread` and a clean
end, never an error reply. A watch keeps only its position in the store's change log,
never a queue of changes. If more than 256 cards changed after that position
while the reader was not keeping up, the watch sends `reread` and ends; the
phone reconnects. **(0.88.0)** The watch also sends `reread` and ends when an agent's
name that a card lacked can be read, for example shortly after a start of the
computer: the card itself hasn't changed, and only the list has the name.
The store keeps the newest 4096 change-log rows; a cursor
older than those gets `reread`.

**What a reader may rely on:**

- Within one stream, `version` always rises, and it skips numbers: for cards
  that this reader's features hide, and because several changes of one card can
  arrive as one item. A gap doesn't mean a lost item.
- A stream doesn't leave items out. It delivers every change in order, sends a
  `reread`, or ends. To resume, open a new watch with the last cursor received,
  also when a `reread` came after it. Without a cursor, open it without one.
- A `reread` can come at any time. After one that replaced a large item the
  stream continues; after the other mid-stream causes it ends. Either way, read
  the list and keep the stream for as long as it's open.
- A `consent.list_pending` sent after a `reread` is at least as new as that
  `reread`. Replace all pending cards with it and apply later items on top. An
  item that was on its way can briefly show an older state of its card, but the
  card's last item always carries its latest state.
- Names are looked up when a card is read. A name that becomes known later or
  changes sends no item; it changes the list's `revision` (0.76.0 also for
  permission asks). An app that shows an id in place of a name reads the card or
  the list again.
- `blockUntilMs` isn't stored, so a change of it alone sends no item. Any other
  item of the card carries its current value. A new `round` on the same card is
  an ordinary `changed` item with a higher `version`.

Never infer an answer or a grant from a watch item's absence, a `removed` item,
a `reread`, or the stream ending: those only say what to read again.

## History of answers (0.78.0)

`consent.history` is a management `query` that lists the answers given on this
computer: what was asked, who answered, when and from which device. Permissions the
person gave or removed through Approvals, and denials they lifted that way, stand in
the same list. An app uses it when `capabilities.provides` contains `answer-history/v1`. Whoever may call
`consent.list_pending` may call it: the local desktop app, a paired desktop and a
paired phone. Every other route is refused with `elicitation_operator_required`.

From 0.89.0, new history entries also keep the facts behind the English words that
Approvals writes. Approvals now uses those facts to serve `words` when it can
describe the whole entry, without changing the saved entry.

```
consent.history {limit?: 1..100, before?: "<cursor>",
                 answered_by?: "person" | "fonso", agent_id?: "<id>"}
-> {entries: [Entry], next_before?: "<cursor>", names: {"<agent id>": "<name>"}, servedAtMs}
```

- **Order:** by `answeredAtMs`, newest first. An app that shows several computers
  merges their entries by this time.
- **Pages:** `limit` is 50 if left out. A page also ends at 256 KiB, including `words`, but has at
  least one entry if there is an older one. Only `next_before` says that more
  follows; send it as `before` with the same filters. It stays valid after a
  restart, and when entries were deleted. Any other text is refused with
  `elicitation_invalid_request`, like every wrong parameter.
- **Filters:** `answered_by: "fonso"` gives what Fonsos answered for their
  workers, and `"person"` everything else, entries of the kind `command` included. `agent_id` gives what was asked for one Fonso, its workers included, and
  every entry that has it in `about`.
- **`names`:** the names of today for the agent ids in `subject`, `about` and
  `answeredBy`.
  An id without an entry has no name any more, or it wasn't found in time.

An entry has these members. One without a value is left out.

| Member | Meaning |
|---|---|
| `id` | The id of the card or permission request, or the entry's own id if there was no request. Its content may be gone already. |
| `answeredAtMs` | When it was answered, by this computer's clock. |
| `kind` | The kind of answer or change. An app shows an entry of an unknown kind, too: `summary` and `choice.answer` are enough for a row. |
| `subject` | Who asked, or who held a permission reported by a module: `agentId`, `headAgentId`, `label`, `viaWorker`, `workerTitle`, `quickSession`, `project`, and `federated` as on cards. `label` is from the time of the entry and can hold an id, so prefer the name of `headAgentId` in `names`. If a service asked and no Fonso, it is the service's name, such as "Spending Tracker" (0.100.0; before, an id such as `reserved:astrocyte`). |
| `about` | `["<agent id>", …]`: the Fonsos the entry is about when they didn't ask themselves, in order and without the ones in `subject`. A permission card of the vault has the vault as its `subject` and names here whom the permission is for. It has everyone the card named, whatever was chosen. |
| `summary` | One line that says what was asked or changed. |
| `title`, `prompt`, `target`, `facts` | As on the card, with `target.id` if it had one. After a lasting answer about files, `facts` always has “Covers” with what was allowed, even if only the button said it on the card (0.98.0). The card's `warnings` stand first in `facts`, each with the label “Warning” (0.99.0). |
| `details` | `[{label, value, code?}]`: what exactly was asked for or changed, where the members above don't say it. |
| `refused` | The same for what the person left out. Only when they allowed a part. |
| `choice` | `id`, `label` (the button as it was pressed), `effect`, `answer` and `standing`. |
| `was` (0.90.0) | On `permission_removed`: `allow` if a permission was revoked, `deny` if a "Don't allow" was removed. If several ended together, it speaks of the first one, as `summary` does. Missing if Approvals couldn't read what it was, and on older entries. |
| `picked` | The labels that were selected on a card with lists. |
| `answeredBy` | `kind` (`person`, `fonso` or, from 0.96.0, `command`), `agentId` of a Fonso, `surface` (`operator_app` on the computer itself), `device` (the fingerprint of a paired device), `deviceName`, `deviceKind`, `deviceRemoved`, and `verified: true` after "Verify it's you". (0.95.0) A reported press can have `place` when neither `surface` nor `device` is known. |
| `shortened` | `true` when long texts were cut. |
| `words` | The facts for showing the entry in the person's language, if the whole entry can be shown that way. |

### The words of a history entry

No additional feature is needed. Use the same text forms as on cards: a phrase,
`"as_written"`, or a join (which can include `written` parts). Each phrase names
its module, including phrases from the service that filed the card. Names in a
phrase are the same ones as in the served English, looked up when the entry is
read. A Fonso without a name is called by its id.

Show the whole entry in the person's language, or show the whole English entry.
When using `words`, show `summary` and `choice.answer`. `details`, `refused` and
`facts` have one `{label, value}` for every corresponding English row, and
`picked` has one text for every selected label in the same order. Only show
`title`, `prompt` and `target.label` in that view if they have words. A
`subject.label` without words is a name and stays as written, including in the
translated view. The English
view still shows them. `choice.label` remains the button label as it was pressed;
the word for the finished answer is `choice.answer`. Each text described by
`words` gives exactly the English beside it when read in English, with one
exception: `summary` is one line of at most 120 characters, and a longer English
one is cut with "…", also before a count: "Revoked · Read issues in… · and 3 more".
Since 0.93.0 `words.summary` then gives the whole sentence, up to about 400
characters. Cut it on the screen where your list needs that. Older versions left
such an entry in English.

(0.95.0) Reported permissions and “Don't allow” rules follow the words of
reported removals. The row texts come from the module that reported the change;
if any required words are missing or unusable, show the English entry in full.

Entries stay in English if they predate 0.89.0, have shortened text or a value
that cannot safely be shown in its form, or name an unknown computer. An entry
also stays in English if its filer did not supply the needed words, including
older tool permission requests that did not retain the words for the reason
and older entries with several picks whose words cannot be matched to the labels.
Earlier removals and lifts, and old macOS permission answers, stay in English.
macOS permission cards are now informational and have no answer.

For example, the words beside `Use "orchard" for example.com` and `Allowed once`:

```json
{
  "words": {
    "summary": {"module":"cingulate", "code":"history_use_secret", "values":{"secret":"orchard", "places":"example.com"}},
    "details": [{"label":"as_written", "value":{"module":"cingulate", "code":"sent_to", "values":{"places":"example.com"}}}],
    "choice": {"answer":{"module":"cingulate", "code":"answer_once"}}
  }
}
```

`choice.answer` is the word for the row, the same in every app: "Not allowed",
"Allowed in part", "Allowed once", "Allowed for an hour", "Allowed for a day",
"Allowed for this run" (0.88.0, the option `allow_run`), "Allowed for this task", "Allowed for this worker",
"Always allowed", "Allowed", "Allowed again", "Revoked", "Removed" or "Deleted", and for a card that isn't
about allowing something the label of the chosen option. `choice.standing: true`
says that the answer left a permission behind that outlasts the one call.
Since 0.87.0, a new entry still says "Allowed in part" when shortening it
leaves no room for the `refused` lines.

For permissions given together, on a card or without one, a `Computers` line in
`details` follows each consecutive group that counts on the same computers.
When they all count on the same computers there is one such line.
A long list can be shortened like every other text. The card of an automation has
no such line: each of its permissions says where that version of the automation runs.
The summary and details name a subject as the card did for that permission, with the
subject id in place of a filed name that the card would ignore.

`code: true` on a line of `facts`, `details` or `refused` says that its `value` is a
command, to be shown in a fixed typeface. Approvals sets it only where it wrote the
line itself, never by what a requester called it. Entries from before 0.78.0 can lack
it.

`deviceName` is the name that Connected Devices gives out now, or the last one that
it gave out. `deviceKind` is `computer` or `phone`, and is left out when that isn't
known. `deviceRemoved: true` says that the device isn't paired any more.

A computer in the summary or the details is called by the name that Connected Devices
gives out now. (0.89.0) One that isn't paired any more keeps the last name that it gave
out, also after a restore. Before, it was "Unknown computer" and the start of its id.

(0.89.0) After a [restore onto a new computer](restore-command-v1.md), an answer that was
given on the lost computer itself has no `surface`. Its `device` is an id that stands for
that computer, with `deviceName` and `deviceKind: "computer"`. An app shows it like any
other device that's gone.

For a settings card, `details` names the changed settings and never their values:
"Example Tools: Waiting time" when the card had
[`fieldTexts`](#what-changes-in-words-0780), otherwise the module id and the path.
`summary` names the modules in the same way.

An entry never holds what the person typed, the text of a temporary preview,
scripts, signed statements or signatures. See the
[samples](../../test-vectors/answer-history-v1/README.md).

### Removed permissions

A removal with `permissions.revoke` adds an entry of kind `permission_removed` for
each target whose outcome is `revoked`, `stopping` or `pending`. A refusal, a
declined question, a permission that was gone already and a removal that was asked
for before add none. Removing a permission on all computers after removing it on
this one is a new removal.
Once confirmed and checked, a removal continues even if the caller disconnects.
Approvals records it after the service answers (or as `pending` when only the
stored removal is known), before waiting for the message bus. If Approvals itself stops between
storing a removal and recording its history, the removal can go ahead without an entry.

(0.90.0) A module can also report permissions that ended with a switch or button of
its own, such as a plugin's. That gives one entry for the press, even if it ended
several permissions: `summary` names the first one and counts the others (` · and 3
more`), and `details` has a line for each. If different Fonsos had them, there is no
`subject`, and `about` lists the Fonsos.

(0.94.0) A `permissions.revoke` result with `ended` uses the same grouped form for
that target's entry. The pressed permission comes first; the others follow in
the order the module reported, with their `words` when they fit. This makes no
extra entries for the other permissions. Without `ended`, the entry is unchanged.
(0.103.0) If all of them have the same `subject_label`, `details` has it once, as `About`.

- For one permission, `summary` is `Revoked · ` and its `scope_label`, and for a denial
  `Removed a "Don't allow" · ` and its `scope_label`. If the row has no scope text,
  the summary uses its subject or says `a permission in` and the module name.
  (0.103.0) Where the `scope_label` doesn't have every word of the `subject_label`, the
  `subject_label` stands before it: `Revoked · Speech and media keys · can read the
  secrets of 2 credentials in this group`. This holds for a permission that was removed
  on the Permissions page, not for one that a module reports.
  When Approvals couldn't identify the row it says why and leaves the entry in English.
  Entries already stored keep their earlier spelling and punctuation.
- `subject` is who had it: `agentId` for a Fonso, a `label` for others. (0.103.0) For a
  `module` without a label, it's the name that its module declares, as on the page.
  For an `installed_module` this label is `module_id` alone, or `label (module_id)`
  if the module supplied a different name, as in the removal question. Only the
  Approvals-written `Everyone in …` and `You` have `words.subject.label`.
- `details` has the permission's own texts, the module that kept it, and where it
  was removed.
- For new entries, Approvals retains the words of the permission texts it shows,
  assigning phrases without `module` to the part that kept the row. If the rows
  lack usable words, the removal is still recorded and the whole entry stays English.
  The same happens when the facts don't fit into the entry, for example when one press
  ended more than about 40 permissions.
- `choice` has the id `this_computer` or `all_computers`, the effect `remove` and
  the answer "Revoked", or "Removed" for a denial. It says what the person asked for: a removal that still
  waits is marked on the Permissions page.

(0.95.0) Entries from `permissions.report_removed` and
`permissions.report_given` can say `answeredBy.place`: show `this_computer` as
“This computer”, `paired_computer` as “A paired computer”, and `phone` as “A phone”.
“This computer” means the computer whose history this is, not the one showing
the history. The place is what the module reported, not which app was used. If
the module reported a device, the entry has the device and not a place. If there
is no device, surface or known place, don't show anything, not even a dash. When
another computer restores this history, the original `this_computer` place
becomes the device that stands for the original computer. For examples, see the
[removal samples](../../test-vectors/history-removals-v1/README.md).

(0.96.0) `answeredBy.kind` is `command` when a command changed the permission and nobody
was asked for “Verify it's you”. The person could have run it, or a Fonso, or a script. So
don't name a person and don't say “you”: show it as “A command on this computer”, or the
place as above. Show an entry of a kind that you don't know as if nobody were known.

### Permissions given and denials lifted without a card (0.79.0)

A person can give permission with a switch, while installing from the Catalog, or
while confirming a permission on the Permissions page. They can also take back a
shared "Don't allow" there. One [`fleet.record_publish`](consent-requester-v2.md#fleetrecord_publish-0780)
call adds one `permission_given` entry for the permissions it newly queues and one
`denial_lifted` entry for the lifts it newly queues. A mixed call can add both.
Already queued or published records add nothing; a new record in place of an expired
one counts. A refused call adds nothing.

- **`permission_given`:** `summary` and `details` describe the permissions as on a
  signed permission card, in call order. `choice` has id `allow`, effect `grant`,
  and `standing: true`. It says "Always allowed" when every permission is for use
  with no end, and "Allowed" otherwise.
- **`denial_lifted`:** A new `summary` says how many "Don't allow" rules were taken
  back on all computers. It adds a holder or subject after a dot only when that
  holder or subject is the same across all the rules. `details` gives each known
  row's sentence under "No longer counts". When all the sentences have phrases,
  the entry has `words`, with the sentences from `cingulate-grant`. Old entries
  keep their English. `choice` has id `lift`, effect `lift` and answer
  "Allowed again". It leaves no permission behind, so `standing` is absent.
- Neither has a `subject` or a choice label: nobody asked and no card was shown.
  `about` names the agents whose permissions or denials they concern, so the
  `agent_id` filter finds them. Agent names in the sentences are filled in when the
  app reads the history.
- `answeredBy.kind` is `person`, with `surface` and `device` as for removals when
  known. Both are absent when the Catalog's service sends the records. The entry
  doesn't say `verified`: the operation doesn't check signatures.

When a `permissions.prepare` reply includes `publish_accepts: ["subject_names"]`,
an app can pass the returned `subject_names` to `fleet.record_publish` for the history.
Local modules can also use the `fleet-record-publish-names/v1` capability. Without
either sign, send the call without `subject_names`.

#### Permissions and rules reported from a page (0.95.0)

A [`permissions.report_given`](permissions-v1.md#permissionsreport_given-0950)
call adds one history entry for the press. The entry id starts with
`gv_report_` and includes the reporting module and the press id. It doesn't
certify a check or change any permission: it records what the module said it
already changed. The entry only says `verified: true` if the module reported
that the press passed “Verify it's you”.

- **`permission_given`:** `summary` is `Allowed · ` followed by the first row's
  scope label. `choice` has id `allow`, effect `grant` and `standing: true`. Its
  answer is “Always allowed” if none of the rows has an expiry or ends with its
  holder, and “Allowed” otherwise. The details can have “Allowed with”, “About”,
  “Permission”, “Kept by” and “Counts on”.
- **`denial_given`:** `summary` starts `Set a "Don't allow" · `. `choice` has id
  `deny`, effect `decline`, `standing: true` and answer “Not allowed”. The details
  use “Set with” and “Don't allow” instead of “Allowed with” and “Permission”.
  Apps that don't know the kind still show `summary` and `choice.answer`.
- As with reported removals, several rows give a count in `summary` and a line
  each in `details` while they fit. `subject` is the holder when known and `about`
  lists the different Fonsos when there is no one holder. A history filtered by the
  `agent_id` of any of them has the entry. See the [samples](../../test-vectors/history-given-v1/README.md).

### `consent.history_delete`

`consent.history_delete {}` deletes the history on this computer and returns
`{deleted: <number of entries>}`. The callers are those of `consent.history`.

**It always asks for "Verify it's you".** A paired phone sends
`userPresence: "verified"` after its own check, which counts only from a production
build. For a desktop, Approvals asks on the caller's own computer: "Delete the
history of answers on this computer?" Without the check the call is refused with
`elicitation_presence_required`, and nothing is deleted.

- All entries go, and the kept names of devices. One new entry stays: kind
  `history_deleted`, summary "History deleted", with the time and the device.
  A late reply to an answer or a name lookup started before deletion doesn't
  put a name back. A repeat answer (`alreadyAnswered: true`) fetches no device name.
- The content of settled cards that their requester has acknowledged goes as well.
  Until 24 hours after settlement, `consent.outcomes` still serves the card's id
  and settlement time with `state: "expired"`, without the answer (0.87.0).
- Permission requests that were settled a day ago or more go, too.
- An answer that its requester may still want to read stays until a day after it was
  given: a card without an acknowledgement, and any younger permission request.
- Open cards, permissions and removals that wait are not touched.
- The deleted text is also overwritten in the database file. A copy of that file that
  `ck upgrade` made before an update keeps it until CortexKit deletes the copy, usually
  after a day, and `ck upgrade --undo` brings it back.

## Temporary previews (0.50.0)

A generic consent card may carry a temporary preview: content, such as a full
Mail draft, that the person reads before approving and that Approvals keeps
only in memory until the card settles. Cingulate advertises
`transient-preview/v1`. The filing side is in
[the requester contract](consent-requester-v2.md#temporary-previews-0500).

**Readers opt in.** Only a reader that declares `clientFeatures:
["transient-preview"]` sees these cards. For any other reader,
`consent.list_pending` and `consent.watch_pending` omit the card (including
its removal ids), `consent.get` refuses `elicitation_not_found`, and
`consent.answer` refuses `elicitation_transient_preview_required`. A list
revision taken with the feature ends `:transient-preview`.

**The marker.** While the card is pending, `consent.list_pending`,
`consent.get` and watch items carry only
`transientPreview: {"label": "<label>", "bytes": <size>}`, where `bytes` is
the text's size in bytes of UTF-8. They never carry the text or
`previewDigest`. A settled card carries no marker: the text is gone.

### `consent.preview_open`

A management `query` admitted on the same operator routes as `consent.get`
(paired phone, paired desktop, verified local desktop). Paired transports
treat it as a read and don't retain its reply.

```json
{"elicitationId": "el_1", "clientFeatures": ["transient-preview"]}
```

The params are closed. On a pending card the reply is

```json
{"label": "Draft", "text": "<the full text>", "challenge": "<64 lowercase hex>"}
```

`challenge` is 32 bytes from a CSPRNG, issued for this open and held only in
Approvals' memory, bound to the card, its current preview and the opening
device: the paired route's device fingerprint, or the verified local desktop.
Devices open separately and concurrently. All challenges of a device for a card
count while the card is open, up to the last 16 (0.98.0). So an app may drop the
text while its window isn't the active one, for example behind the window for
"Verify it's you", and open it again. Before 0.98.0 only the newest one counted, and
an answer that was on its way was refused with `elicitation_card_changed`.

| Refusal | Cause |
|---|---|
| `elicitation_transient_preview_required` | `clientFeatures` lacks `transient-preview`. |
| `elicitation_not_found` | No such card, or the card isn't visible to this reader. |
| `elicitation_invalid_request` | Extra params, or a card without a temporary preview. |
| `elicitation_not_pending` | The card was answered, declined, expired or withdrawn; its text is gone. |
| `elicitation_operator_required` | Not an operator route with a device identity. |

### Answering

An approving answer (a choice with effect `grant`) on a pending card adds
`previewChallenge`: a challenge that an open on this device returned for this
card, best the latest. A decline needs none. These refusals record nothing and return the
current card (marker only), which stays pending:

| Code | Meaning |
|---|---|
| `elicitation_preview_required` | The approve has no `previewChallenge`. A reader that missed the marker is refused here too. |
| `elicitation_card_changed` | The challenge isn't a live one issued to this device for this card and its current preview: another card's (even with identical text), another device's, or one from before a restart. A card that was asked again with other content is a new card with an id of its own, so its challenge is another one, too. Open the card again. |

A bad challenge never settles a card and never reopens a settled one.
`previewChallenge` on a decline, on a card without a temporary preview, or as
a non-string refuses `elicitation_invalid_answer`. Once the card has settled,
repeating the recorded choice returns the settled record
(`alreadyAnswered: true`) without checking the challenge, which is already
gone; a different choice gets `conflict`. No answer reply, refusal message
or detail ever carries the text or a challenge.

When the card is answered, declined, expired or withdrawn, Approvals drops the
text and every challenge in the same step. If Approvals restarts while the
card is pending, it withdraws the card; the phone sees an ordinary withdrawal.

### Rules for the apps

- Call `consent.preview_open` when the person opens the card, and again when
  they come back to it from the background.
- Check that the returned label and byte count match the card's marker.
  Ignore a reply that arrives after the card was closed, backgrounded or
  changed.
- Show the text as literal text: keep line breaks and tabs, and don't follow
  links or load remote content.
- Show the full text before allowing an approve, refuse to approve if the open
  failed, and keep Decline available.
- Keep the text and the challenge in memory only. Never write them to disk,
  caches, notifications or logs. Drop them when the card closes, the app goes
  to the background, the connection is lost, or the card settles.
- A push notification carries only a pointer, as today.

The challenge proves that this device opened this card's text before
answering, not that the person read it; the rule to show the full text before
an approve covers that. See the
[served samples](../../test-vectors/transient-preview-v1/README.md).

## Send-once choices on complete temporary previews (0.51.0)

Cingulate advertises `transient-preview-once/v1`. A reader that sends both
`transient-preview` and `transient-preview-once` in `clientFeatures` receives
`transientPreview.complete: true` on a pending preview when the filer has
asserted it covers the whole content. An option marked for one send carries
`once: true` only while the card has that preview marker. Neither member is
sent as `false`. A settled card has neither the marker nor `once` on any
option. These additions apply to `consent.list_pending`,
`consent.get` and the cards in `consent.watch_pending`.

A reader that declares only `transient-preview` sees the same cards without
either member. A reader without `transient-preview` still cannot see them.
List revisions for readers with both features end `:transient-preview-once`;
watch cursors are unchanged and replay uses the watch's current features.
If the reader changes its feature set, fetch a fresh list or open a watch
without a cursor so unchanged cards get the right shape too.

`consent.preview_open` and `consent.answer` still require only
`transient-preview` for these cards. They accept `transient-preview-once`
without changing behavior. Send the same full `clientFeatures` list on every
call. An approve still needs this device's `previewChallenge`, which Approvals
binds to the card's stored preview digest. Do not send a digest in the answer. `requirePresence`
still applies, and neither answer replies nor refusals contain the text or
challenge. This choice does not set a standing permission.

See the [filer contract](consent-requester-v2.md#send-once-choices-on-complete-temporary-previews-0510)
and the [served samples](../../test-vectors/transient-preview-once-v1/README.md).

## A choice with its own check (0.70.0)

Cingulate advertises `option-presence/v1`. An option with `require_presence: true`
asks for "Verify it's you" by itself, on a card that carries no
`requirePresence`. Declare `option-presence` in `clientFeatures` on every list,
get, watch and answer to be offered such options. Without it, the option is left
out of pending cards and the rest stays answerable; an answer that names it
returns `ok: false` with `elicitation_choice_not_offered`.

- **Phone.** Run "Verify it's you" only when the person picks this option, then
  send `userPresence: "verified"`. It counts only from a production build, as for
  [`requirePresence` cards](#card-picks-and-verify-its-you-0340).
- **Local and paired Desktop.** Send the answer only. Cingulate asks for "Verify
  it's you" while the call is open and uses the option's label as its text.

Without a passed check the answer returns `elicitation_presence_required` and
the card stays pending. An accepted one records `presence: "verified"`. A settled
card lists all options to every app, without the member. List revisions for
readers with the feature contain `:option-presence`. If the card also has a
[temporary preview](#temporary-previews-0500) or
[picks](#card-picks-and-verify-its-you-0340), what those sections require of an
approval applies to this option, too.

See the [filer contract](consent-requester-v2.md#a-choice-with-its-own-check-0700)
and the [served samples](../../test-vectors/option-presence-v1/README.md).

## Signed permissions on an ordinary card (0.78.0)

Cingulate advertises `option-grant/v1`. A `consent` card can offer permissions that
the device signs, so that they count on every computer they name: behind an option
and behind the ticks of a section of `cardPicks`. Declare `option-grant` in
`clientFeatures` on every list, get, watch and answer to be offered them.

**With the feature,** an option can carry `grant`, and a section `signsGrants: true`:

```json
{"id":"always_exact","label":"Always allow emails to anna@example.com","effect":"grant",
 "grant":{"record_b64url":"…","payload_b64url":"…","card":{…},"signing":"check"}}
```

`card` is rendered as on a [grant card](#grant-cards-0450), with names. Show its rows
and computers before the person signs, from the app's own reading of the payload.
`signing: "check"` means that the device asks for "Verify it's you" before it signs.
Since 0.80.0 it can also be `"tap"`, see [Signing with a tap](#signing-with-a-tap-0800).
An app that can't sign without the check may always sign with it. Treat an unknown
value as `"check"`.

**Without the feature,** the option has another `label`, which says that the choice
counts on this computer, and neither member is there. The card is complete, and its
answer is that choice. `consent.list_pending` has another `revision` with the feature
than without it, so keep a revision only for calls that name the same features.

**Once the card is answered,** the chosen option has the `label` of what the person
really gave, with and without the feature: the one for all computers if the answer was
signed, otherwise the one for this computer (0.87.0). The history has the same words.
Choosing that label doesn't require decoding the permission. Only the requester
gets the signed containers.

### Signing with a tap (0.80.0)

A device can have two keys. The first asks for "Verify it's you" at every signature.
The second signs without asking, so it counts only for everyday permissions.
`signing: "tap"` stands beside a record if a tap is enough for an answer that signs
only this one record. Approvals says so if all of this holds, otherwise `"check"`:

1. The permission is an everyday one: an agent or a project may use a plugin, an
   account connected through a plugin, or a single website. The function `everyday`
   in the crate `cingulate-grant` decides.
2. The person's setting in Approvals on this computer is "Tap to approve".
3. The card doesn't have `requirePresence`, and the option doesn't have
   `require_presence`.

What the app does:

| The answer signs | Sign with |
|---|---|
| one record, and it says `"tap"` | the second key, if the device has one, otherwise the first |
| one record that says `"check"` | the first key |
| two or more records, whatever they say | the first key |
| anything, with an option that has `require_presence` | the first key |

The first key is always right. In `consent.picked_grants`, `signing` can't know which
option the person will choose, so the last row matters there.

**It can change while the card is open,** because the person can change the setting.
The list's `revision` then moves on, and `consent.watch_pending` sends a `changed`
item. After that, ask `consent.picked_grants` again, too. An answered card keeps what
it said. Approvals decides by the setting at the moment of the answer, so a tap can be
refused although the card said `"tap"`:

| Signed with the second key | Reply |
|---|---|
| One record, and a tap is enough | The answer counts. It has no `presence`, because nobody was checked. |
| Anything that a tap isn't enough for, or with a key that was removed | `ok: false` with `elicitation_presence_required`, the current card and a `message`. The card stays open. Sign again with the first key. |
| One record, but the signature is over something else | The error `elicitation_invalid_answer`. The card stays open. Read again what to sign. |

[Grant cards](#grant-cards-0450), settings cards, automation installs and
`permissions.prepare` take the first key only.

### `consent.picked_grants`

What a section signs depends on the ticks, so ask when the person has made them:

```json
{"method":"consent.picked_grants","params":{"elicitationId":"el_7","picksDigest":"…",
 "selections":{"gmail":["cedar","marble"]},"clientFeatures":["option-grant"]}}
```

```json
{"grants":[{"section":"gmail","grant_id":"…","record_b64url":"…","payload_b64url":"…",
            "card":{…},"signing":"check"}],"picksDigest":"…"}
```

It is a query for the callers of `consent.get`, and stores nothing. It checks
`picksDigest` and `selections` as an answer does and refuses alike, for example with
`ok: false` and `elicitation_card_changed`. `grants` is empty when no ticked option
has a permission. The params are closed. Without the feature it refuses
`elicitation_option_grant_required`, and on a card that isn't pending
`elicitation_not_pending`. Ask again after every change of a tick.

### The signed answer

The device signs the record of the chosen option, then the records from
`consent.picked_grants` in their order:

| Records | The answer carries |
|---|---|
| none | no signature |
| one | `grantSignatures` with one entry `{grant_id, signer, signature_b64url}` |
| 2 to 64 | one [`grantListSignature`](#one-signature-for-a-whole-card-0750) over their digests |

- An answer that declares the feature and takes something with a permission must carry
  the signature. Otherwise it refuses `elicitation_invalid_answer`, and the card stays
  open. So does a signature for something that the answer doesn't take, and one from
  an app that didn't declare the feature.
- `signatureList` is on the card when an answer can sign two or more records, for the
  issuers of all of them. While it is `false`, offer only answers that sign one record
  or none.
- Sending the same answer again returns `alreadyAnswered: true`. Another signature or
  another choice returns `conflict`.
- **Send new signatures after a change of a tick.** A signature over the old record
  refuses `elicitation_invalid_answer`, and the card stays open. For a single record,
  Approvals needs the device's key from Connected Devices to notice that. Without it
  the answer counts, the issuer refuses the permission later, and nothing is allowed.

**Nobody is asked twice.** If the card has `requirePresence`, or the option
`require_presence`, the signature stands for that check, on every route. Don't ask
again, and Cingulate doesn't call `operator.confirm`. It verifies the signature
against the keys that Connected Devices knows for "Verify it's you". A signature by a
second key never stands for a check (0.80.0).

| Result | Reply |
|---|---|
| It verifies | The answer counts and records `presence: "verified"`. |
| It doesn't | `ok: false` with `elicitation_presence_required`. The card stays open. |
| Connected Devices can't answer | The error `consent_unavailable`. Nothing is stored. Send the same answer again later, without a new signature. |

The signature stands for the check of the whole answer, also for ticks without a
permission to sign. The question of `operator.confirm` wouldn't say more: it shows at
most the card's title, never the ticks. In both cases it's your app that answers for
sending exactly what the person ticked.

A `userPresence` beside a signature changes nothing. On a choice that needs no check,
the answer has no `presence`, whichever key signed. If Connected Devices doesn't know
the key or can't answer, the answer still counts there, and the issuer of the
permission decides. An answer that signs nothing goes through the check as before.

See the [filer contract](consent-requester-v2.md#signed-permissions-on-an-ordinary-card-0780)
and the [served samples](../../test-vectors/option-grant-v1/README.md). To publish
permissions that were signed where no card is shown, see
[`fleet.record_publish`](consent-requester-v2.md#fleetrecord_publish-0780).

## Dangerous choices (0.6.0)

An option can carry `group: "danger"`, for a permission that is much broader than
what was asked for. Declare `option-group` in `clientFeatures` on every list, get,
watch and answer to receive these options, and draw them apart from the others,
never as the preselected or main action. Without the feature Approvals leaves them
out, also on a settled card, so `answeredChoiceId` can name an option that isn't
listed; the card doesn't say that something is missing. An answer that names such
an option without the feature is refused with the transport error
`elicitation_option_group_required`. See
[Danger option group](danger-option-group.md).

## Sign-in button (0.74.0)

Cingulate advertises `consent-sign-in/v1` and, beside it, `consent-sign-in/v2`.
A `consent` card can carry `signIn`: the data for a button that opens a service's
sign-in again, because the saved one lacks a permission. Every operator read has
it, on every route and without a client feature:

```json
{"signIn":{
  "label":"Add access…",
  "provider":"mcp",
  "id":"oauth:mcp:mcp.cloudflare.com-08594bff",
  "resource":"https://mcp.cloudflare.com/mcp",
  "scopes":["account:read","user:read","workers:read","workers:write"]}}
```

`provider` is `mcp`, `google-workspace` or `slack`. The `google-workspace` and
`slack` forms (0.77.0) carry `label`, `provider`, `id` and `scopes`, and no
`resource`, because the vault knows their address itself:

```json
{"signIn":{
  "label":"Add permission…",
  "provider":"google-workspace",
  "id":"oauth:google-workspace",
  "scopes":["https://www.googleapis.com/auth/gmail.modify"]}}
```

An `mcp` button carries `resource` and 1–512 scopes; its `id` starts with
`oauth:mcp:`. A `google-workspace` or `slack` button has 1–64 scopes, and its `id`
is `oauth:<provider>` or `oauth:<provider>:<label>` with a nonempty label.

- **The button is no answer.** Pressing it sends nothing to Approvals, and the
  card stays pending. The filing module closes it when the access is there.
- **On the computer whose card it is,** draw a button with `label`. It calls the
  vault's `login.start` with `replace: true` and passes on the button's members
  that stand on the card at that moment, so `resource` is passed only when it is
  there on the card and is never added or dropped. Take the members from the
  newest read or watch item, because they can change while the card is open.
- **Every other app,** on a phone or on another computer, shows where the sign-in
  is done instead of the button.
- **Only while the card is pending.** A settled card can still carry `signIn`; show
  neither the button nor the place then.

The options are answers as on any card. All of them are declines, and none needs
"Verify it's you".

**Who asks (0.78.0).** The card belongs to Service Connections, and `requesterName`
says so. Its `subject` can name the Fonso that met the missing permission, with
`agentId`, `headAgentId` and `label` as on other cards. See the
[samples](../../test-vectors/consent-sign-in-asked-by-v1/README.md).

**The card can change while it is open.** `title`, `prompt`, `facts`, `signIn` and
`subject` can change under the same `elicitationId`. The list's revision moves on, and
`consent.watch_pending` sends a `changed` item. No new pointer or notice comes for
it. Draw the new content in place.

**Why it was closed.** A `withdrawn` card can carry
`withdrawnReason: "access_added"`: the person gave the access, so say "Access
added". Without the member, say what the app says today for a withdrawn card. Any card can
carry the one other value, [`person_stopped`](#closed-because-the-person-stopped-the-fonso-01000).

An app that doesn't know `signIn` still offers the card's answers. See the
[filer contract](consent-requester-v2.md#sign-in-button-0740), the
[served `mcp` samples](../../test-vectors/consent-sign-in-v1/README.md) and the
[Google Workspace and Slack samples](../../test-vectors/consent-sign-in-v2/README.md)
(0.77.0).

## Sandbox-escape approvals (0.28.0)

Declare `clientFeatures: ["sandbox-escape-approval"]` (alongside any other
supported features) on `consent.list_pending`, `consent.get`,
`consent.watch_pending` and `consent.answer`. A reader that does not declare the
feature does not receive the card, including its removal on a watch. An
operator surface that can render the card can read it while pending but must
not offer to answer it unless it is an approving device.

Operator readbacks carry `sandboxEscape` with the
[request fields](consent-requester-v2.md#sandbox-escape-requester-0280), using
their original nested snake_case names. In `reason` and in every path, U+FFFD
stands for a hidden, control or direction character (0.76.0). If the card has the text
`commandNote`, one line of at most 500 characters, show it as it is directly under the
command (0.88.0). It says what the person should know about the command: that it
[couldn't be read in full](consent-card-text-v1.md#sandbox-escape-card-text-0280), or
since 0.94.0 any other sentence of the service that filed the card, for example that only
one program of a longer command runs outside. It changes nothing that a choice allows. Render the complete `command` as plain
data in a fixed-width block, never shortened, and follow the
[fixed card text](consent-card-text-v1.md#sandbox-escape-card-text-0280) for the
subject, warning, folder, shell, background line, reason and deadline.

Use `choiceId` of `run_once` or `decline`; no envelope or typed input is used.
`decline` is the default. A paired phone or desktop with the renderer feature
can decline without build verification. A paired phone can approve `run_once`
only on a route with `peer_build: "production"` on the daemon's stamp; a card
with `requirePresence: true` also needs `userPresence: "verified"`. The build
stamp verifies the current connection, not just the device's roster entry. On a
route without it the approval is refused with the transport error
`peer_build_not_production`, or, on a card with `requirePresence: true`, with the
result code `elicitation_presence_required`. The card stays pending; a phone with a
release build of the app, or a desktop, can approve it.
On a paired desktop, Cingulate asks for "Verify it's you" (`operator.confirm` on the
answering route) only when the card has `requirePresence: true`, as on every other
device (0.78.0). If the check does not confirm, the answer returns
`elicitation_presence_required` and the live card stays open. Decline never prompts.
A paired desktop, and since 0.80.0 a paired phone, reads `requirePresence: false` on a
sandbox-escape card that needs no check, so a tap is enough. If the member is missing,
the other computer has an older version. A desktop is then asked for every approval of a
sandbox escape, whatever the card says; a phone can't tell whether the person chose the
check, so ask for it.

The renderer feature by itself is not approval authority. An answer from an
operator surface without device authority or without the renderer feature refuses
`elicitation_sandbox_escape_approval_required`.
An otherwise authorized answer at or after the deadline refuses
`elicitation_expired`. A missed card is `expired`, not an answer. Notices carry
only card metadata, never the command, folder, shell or reason.

<a id="local-desktop-sandbox-escape-check-0510"></a>

### Local Desktop sandbox escape: "Verify it's you" (0.51.0)

When the serving module lists `sandbox-escape-card-presence/v1` in
`capabilities.provides`, Run once and Always allow on the daemon-stamped local
`operator_app: alfonso-desktop` route ask for "Verify it's you" only when the
card has `requirePresence: true`. Show
the "Verify it's you" hint exactly when that field is true. The sandbox guard (AFT) files the flag
at the Careful and Locked safety levels. At Open and Balanced, the flag is
absent and the verified Desktop press is enough. Cingulate decides at answer
time from the flag on the stored card, not from anything the reader sends. A
failed or refused "Verify it's you" returns
`elicitation_sandbox_escape_approval_required` and leaves the live card pending.

Without the capability, older services prompt for every local Desktop
approval of a sandbox escape regardless of the card's `requirePresence`.
Local Desktop declines never prompt.

### Worker attribution (0.44.0)

Reads of a worker's sandbox-escape card can include `subject.workerTitle`, a
plain-text title from Agent Coordination. The stamped head remains the subject
agent. Follow the [fixed attribution text](consent-card-text-v1.md#worker-attribution-0440)
when the title is present; without it, show “A worker asked.” as before.
Since 0.77.0 a worker's permission requests (`tool_permission` and `macos_permission`)
carry it, too.
See the [served readbacks](../../test-vectors/sandbox-escape-worker-title-v1/README.md).

### Always allow these programs (0.43.0)

Declare `sandbox-escape-always` in `clientFeatures` alongside
`sandbox-escape-approval` on `consent.get`, `consent.list_pending`,
`consent.watch_pending` and `consent.answer`. For cards filed with
[`always_programs`](consent-requester-v2.md#always-allow-these-programs-0430),
these readers receive `sandboxEscape.always_programs` and the
`always_programs` option (effect `grant`), labelled "Always allow these programs for this
project". Other sandbox-escape renderers still receive the card with only `run_once` and
`decline`. `decline` stays the default.

Declare `sandbox-escape-always-label` as well (0.90.0) to get the clearer label "Always let
these programs run outside the sandbox in this project", with its own phrase in `words`.
Declare it only if the app shows the label as served and decides by `id` and `effect`: the
label can change again. Public desktop apps compare the older label word for word, so
without this feature it never changes.

Send `choiceId: "always_programs"` only if offered. It is an unknown choice
without the feature. When `sandboxEscape.always_programs.worktrees` is present,
send `includeWorktrees` as a boolean reflecting the checkbox. Omit it if there
are no worktrees and for every other choice. An invalid choice or checkbox
field refuses `elicitation_invalid_choice` and leaves the card pending.
Operator reads and answer results echo `includeWorktrees` when supplied, only
to surfaces declaring the feature. Requester readbacks spell the field
`include_worktrees`.

The same approval rules as `run_once` apply, including the verified
production phone connection and paired desktop "Verify it's you". On a local,
unscoped, non-federated `direct` route stamped `operator_app: alfonso-desktop`
by the daemon, the [local Desktop "Verify it's you" rule](#local-desktop-sandbox-escape-verify-its-you-0510)
determines whether to prompt. The fixed summary when it prompts is “Always allow
the programs shown in Alfonso for this project, outside the sandbox”. Follow the
[fixed card text](consent-card-text-v1.md#always-allow-these-programs-0430) for
the additional fields, option and checkbox.

## Vault secret-use approvals (0.12.0)

Cingulate advertises `secret-use-approval/v1`. Only a daemon-stamped
`reserved:callosum` paired phone or desktop route, or the
[trusted Alfonso desktop](#desktop-vault-approvals-0320) may read or answer
`kind: "secret_use"`, including local-use statements. Both need
`clientFeatures: ["secret-use-approval"]`. List, get and watch hide these cards
from clients without the feature and from all other callers;
watch also hides removal ids after payload pruning. Both allow and decline
require the feature; missing it refuses `elicitation_secret_use_approval_required`.
Get without the feature refuses `elicitation_not_found`.

The flat phone record carries `secretUse: {items: [{request_id,
statement_b64url}]}`. Nested fields keep the vault's snake_case spelling. Decode
each canonical statement and render its agent, secret, scope, coverage, use,
offered durations and request deadline. The subject label comes from Cingulate's
route-stamped agent resolution for AFT and Cerebellum filers. (0.68.0) If the
route is a worker acting for a stamped agent, `subject.viaWorker` is `true`
and `subject.workerTitle` is included when available; without a stamped agent,
the worker card shows the requester's display name. Generic title, prompt and
allow/decline labels are fixed by Cingulate, never supplied by the filer. The
statement's `duration` token is rendered with the words in
[Secret-use card text](consent-card-text-v1.md#secret-use-card-text).
The default is decline and
`onExpiry` is deny; the earliest `request_expires_at_ms` is `expiresAtMs`.

Decline uses `choiceId: "decline"` with no envelope. For Allow on a paired route,
first send the signed envelope to the vault's `secret.approve` with `card_ref` equal to this
`elicitationId`; then answer Cingulate with `choiceId: "allow"` and the exact
`envelope_b64url` sent to the vault. Cingulate checks, without verifying the
signature:

- strict unpadded base64url, RFC 8785 canonical JSON and exactly
  `{v, items, decision, duration, grant_expires_at_ms, device_fingerprint,
  issued_at_ms}`; `v` is `ck-secret-use-envelope/v1`, `decision` is `allow`;
- every integer is nonnegative and at most 2^53 − 1, with no floats;
- `device_fingerprint` equals the answering route's fingerprint;
- 1–16 items with closed shape `{request_id, statement_sha256}`, no duplicates,
  each naming a card item and the lowercase SHA-256 of its decoded statement;
- `duration` is offered by every listed statement.

The library [`cingulate-statements`](../../crates/cingulate-statements/README.md)
reads the statements and builds this envelope and the one for vault access.

Malformed or mismatched bindings refuse `elicitation_invalid_request` without
recording an answer. Envelope params on kinds other than `secret_use`
or secret-bearing `flow_install` refuse
`invalid_params`.
Answers at or after expiry refuse `elicitation_expired`, including declines and
same-choice retries. The vault separately checks its signature, live requests,
grant expiry arithmetic, pairing and current sealed-secret incarnation.

Accepted answers on paired routes expose `secretUseAnswer` containing `decision`, optional
`duration`, all card `items: [{request_id, decision}]`, and optional
`envelope_sha256`. Items left out of an allow envelope count as declined.
A whole decline omits duration/hash. The hash is over the decoded exact envelope
bytes and matches the vault grant/audit hash, not a reconstructed decision.
Repeating an allow with a different binding conflicts rather than replacing
the recorded decision. [Single and batch served records](../../test-vectors/secret-use-approval-v1/README.md)
are generated through the real phone get path and pinned byte for byte.

## Desktop vault approvals (0.32.0)

The unscoped, non-federated route stamped `operator_app: alfonso-desktop` by
the daemon can list, watch, get and answer secret-use cards (all statement
versions, including local use) and secret-bearing flow installs. It declares
`secret-use-approval`, the same renderer feature as the phone. Config-plan cards have
[rules of their own](#local-alfonso-desktop-config-plan-answers-0520).

For Allow, the desktop first calls the vault: `secret.approve` with `card_ref`
set to the elicitation id. Only the vault
can grant the approval. It checks that this computer is the vault's home, that
`desktop_approval.mode` is `confirm`, and that the daemon confirmed the person
with "Verify it's you" (Touch ID or the system password). If the desktop cannot get approval from
the vault, do not send Allow to Cingulate; direct the person to the vault's
home computer or the phone instead. Decline needs no vault call.

On success, send `consent.answer` with only `elicitationId`, `choiceId` and
`clientFeatures`. For a flow install, use the card's grant option id. No envelope,
signature or other answer member is accepted. Cingulate records the choice
with `answeredSurface: "operator_app"`, no `answeredDevice` and no phone
envelope binding. The answer does not itself grant anything in the vault.
Since 0.95.0 the notice about such a card goes to the desktop first if the app there can
allow it; if the vault then refuses, the card is still open on the phones. See the [served desktop samples](../../test-vectors/desktop-vault-cards-v1/).

## Vault access approvals (0.29.0)

Cingulate advertises `vault-access-approval/v1`. To read or answer
`kind: "vault_access"`, declare `clientFeatures: ["vault-access-approval"]`
and use the verified, unscoped `alfonso-desktop` operator-app route, a paired
desktop route, or a paired phone stamped by the daemon as a production build.
Older clients, simulators, non-production or unverified phones, other apps and plain local
programs cannot read or settle these cards. List and watch omit inaccessible cards and
watch also hides removal IDs. A get refuses `elicitation_not_found`. An
otherwise admitted operator who lacks this kind's access or renderer gets
`elicitation_vault_access_approval_required` on answer.

The flat app record carries `vaultAccess: {statement_b64url}`. Decode the
canonical `ck-vault-access-statement/v1` defined by [Claustrum §20a][vault-statement]. For an
enrollment, show the proposed and final name, the enrolled principal identifier
with the optional display name beside it, and all initial grants (possibly none).
For a grant, show the principal identifier and the single requested grant. For
each grant, show its operation and whether its selector names an exact credential
or a category. Render the fields as plain text; show the member only if the
statement names one. The subject and requester come from the daemon route stamp,
not from the principal in the statement. Cingulate sets the title to “Vault
access approval”, the prompt to “Review the vault's requested access.”, and the
labels to “Allow” and “Decline”. Decline is the default, `onExpiry` is deny, and
`expiresAtMs` is the statement's expiry.

To allow, first send the signed envelope to the vault's `access.approve`.
Only the vault checks the signature and can grant access. The trusted local
desktop uses the vault's separate development approval route only when the
vault switch allows it, sending the unsigned envelope described in
[Claustrum's development route contract][vault-dev-approval].
After the vault succeeds, send `consent.answer` with `elicitationId`,
`choiceId: "allow"` and the renderer feature. An allow record alone grants
nothing, whether it came from the desktop or the phone. For Decline, call only
Cingulate, with `choiceId: "decline"`. If the card has `requirePresence: true`,
follow the ["Verify it's you" rule for the answering route](#card-picks-and-verify-its-you-0340).
That step governs Cingulate's answer record; it does not change the vault's
authorization flow.
No envelope, signature or other answer fields are accepted; `expectedRound` is
ignored. Answers at or after expiry refuse `elicitation_expired`;
an unanswered expired card is not an allow. See the
[served app records](../../test-vectors/vault-access-cards-served-v1/README.md).

[vault-statement]: https://github.com/cortexkit/claustrum/blob/61fe45d6e2c2562192bf7a86863d2ec4ad63cbd3/docs/wire-contract-v1.md#L7153-L7187
[vault-dev-approval]: https://github.com/cortexkit/claustrum/blob/61fe45d6e2c2562192bf7a86863d2ec4ad63cbd3/docs/wire-contract-v1.md#L7222-L7230

## Vault recovery passkey approvals (0.36.0)

Cingulate advertises `vault-recovery-passkey/v1`. A paired production phone or
paired desktop declaring `clientFeatures: ["vault-recovery-passkey"]` may read
or answer `kind: "vault_recovery_passkey"`. The Allow action makes a passkey
file on the paired device; the terminal uses a separate recovery method. List
and watch omit inaccessible cards, including their removal IDs. A get refuses
`elicitation_not_found`. An otherwise admitted operator without access gets
`elicitation_vault_recovery_passkey_required` on answer.

**(0.50.0)** The verified local Desktop may also list, watch,
get and answer when it declares the feature. Its route is the unscoped,
non-federated `direct` route stamped `operator_app: alfonso-desktop` by the
daemon. Before recording Allow, it makes the recovery file through the vault's
`recovery.passkey_seal_phone` call; only a successful vault seal is followed by
the choice-only `consent.answer`. An Allow record alone makes no file. The
ordinary `requirePresence` rule is unchanged, including the local Desktop's
"Verify it's you" when that flag is present.

An Allow at or after the deadline refuses `elicitation_expired`, even if the
vault already sealed the file. Approvals cannot tell that sealed-but-late answer
from an unsent one; the vault's seal record is the evidence.

The flat app record carries `vaultRecoveryPasskey: {statement_b64url}`. The
phone gets `rp_id`, `prf_input_b64url` and `kem_public_b64url` from the exact
[vault statement](consent-requester-v2.md#vault-recovery-passkey-requester-0360).
Cingulate sets the title to “Make a recovery passkey file” and the prompt to
“For Studio. Your device makes a passkey file that can restore this computer's
vault.” The name is the one that Connected Devices has for the statement's
`computer`; without one the prompt says “For computer `<short>`”, with the first
eight hex characters after `fed-computer:`. An app that knows its own name for that
ID should show it. Before 0.76.0 the prompt always had the characters and said “Your
phone”. The options are Allow and
Decline, the default is Decline, `onExpiry` is deny, and `expiresAtMs` is the
statement's expiry.

The paired device makes the recovery file outside Cingulate before recording Allow.
`consent.answer` takes `elicitationId`, `choiceId` (`allow` or `decline`), and the
renderer feature. If the card has `requirePresence: true`, follow the
["Verify it's you" rule for the answering route](#card-picks-and-verify-its-you-0340).
Do not send the file or an envelope to Cingulate. Answers at or after the
deadline refuse `elicitation_expired`;
an unanswered expired card is not an Allow.


## Recovery key for another computer (0.95.0)

Approvals advertises `vault-recovery-transfer/v1` and `served-time/v1`. Send
both `vault-recovery-transfer` and `served-time` in `clientFeatures` on list,
watch, get, answer and history requests. Only a named production phone paired
to the giver, or the giver's own verified local Alfonso when named, can read or
answer this card. A paired desktop, simulator or forwarded module route cannot.
For other apps it is absent from the list, watch (including removal items) and
history. Shared IDs, watch positions and list revisions can have gaps for
cards an app can't read. Never conclude anything about those cards from a gap.

The card is `kind: "vault_recovery_transfer"`. `vaultRecoveryTransfer` contains
`statement_b64url`, the original unpadded base64url of the signed statement. Read
the statement as defined in the [vault contract](consent-requester-v2.md#recovery-key-for-another-computer-0950).
Display the signed giver and receiver names exactly as written, beside the last
eight hex characters of each `computer` fingerprint. If those suffixes match,
show both complete fingerprints. Don't substitute local names. The supplied
`words` pair the English of the card with the facts for translation.

Before a yes, check the giver against the connection that delivered the card,
and only approve for a known giver and a distinct, identifiable receiver.
Require a fresh `servedAtMs` from the giver, never a fallback to the app clock.
Use the registered vault approval key that requires an interactive check, not
the everyday key that can sign on a tap. After the check, read `consent.get` again to confirm the same statement,
still eligible and pending, before its exclusive expiry. A stale card or a
missing connection can't produce a yes.

The envelope's `issued_at_ms` is the time of the yes by the giver's clock, taken as
described under [the computer's time](#the-computers-time-0720) when the envelope is
built, before the system asks the person. It must not be before the statement's
`issued_at_ms`, must be before its `expires_at_ms`, and at most 120 seconds ahead of the
giver when the answer arrives. There is no maximum age: a slow system prompt changes
nothing, as long as the answer arrives before the end. Never change the time after
signing; if the end has passed meanwhile, throw the signature away.

If the giver's clock was set back after the statement was written, the time of the yes
can lie before the statement's `issued_at_ms`. Don't sign then, and don't use the
statement's time instead. Read the card again: a yes is possible as soon as the
computer's time has reached it. Until then, say that the computer's clock is wrong.

- `choiceId: "allow"` takes `envelope_b64url` and `signature_b64url` in addition
  to `elicitationId` and `clientFeatures`. The signature is over the original
  canonical envelope bytes. The vault checks it; Approvals does not verify it.
- `choiceId: "decline"` takes only the ID and features. No extra answer fields
  are accepted for either choice. Decline is the default; expiry allows nothing.
- A first answer returns `ok: true, alreadyAnswered: false` and `elicitation`.
  The same choice and bytes from the same route can be repeated after the deadline
  with `alreadyAnswered: true`. Another answer after settlement returns
  `ok: false, code: "conflict"` with the settled card. A first late answer returns
  `elicitation_expired`; an invalid answer while open returns `elicitation_invalid_answer`.
- `consent.get` returns `elicitation_not_found` for an unknown or hidden card.
  A well-formed `consent.answer` to either, signed or not, gives the ordinary
  `ok: false, code: "not_found"` result on an operator route. A route without operator
  access is refused just as for any other card.

On a lost reply, read the card back rather than signing again. An accepted yes
has `vaultRecoveryTransfer.envelope_sha256`, the lowercase SHA-256 of the original
envelope bytes. Only a digest matching the app's own sent answer and the expected
`answeredDevice` or `answeredSurface` confirms that its yes won; a decline has
no digest. A recorded approval doesn't say that the receiver installed the key.
No push conveys eligibility. See
[`vault-recovery-transfer-served-v1`](../../test-vectors/vault-recovery-transfer-served-v1/README.md).

## Grant cards (0.45.0)

To read or answer `kind: "grant"`, declare `clientFeatures: ["grant-card"]`.
The supported routes are a paired phone, a paired desktop, or the verified
unscoped `alfonso-desktop` operator app. Simulators cannot answer. There is no
production-build requirement beyond the ordinary operator route rules, and
no `operator.confirm` for grant cards. List and watch omit inaccessible cards,
including removal IDs; an inaccessible get refuses `elicitation_not_found`.
An otherwise admitted operator without grant-card access gets
`elicitation_grant_card_required` on answer.

The app record carries `grant: {record_b64url, payload_b64url, card}`. Use the
structured `card` rendered as described in [grant-payload/v1](grant-payload-v1.md)
or [grant-payload/v2 (0.47.0)](grant-payload-v2.md). Earlier version 2 cards
require `grant-card-groups`. With `grant-secrets/v1` (0.50.0), a card with any
automation holder or secret subject requires `grant-card-secrets`, plus
`grant-card-groups` if it contains action groups. Declare these features in
addition to `grant-card`. Readers without a required feature see the same
list, watch, get and answer behavior as readers without `grant-card`.
Show your own reading of the signed payload, and don't refuse a card because `card`
differs from it: the app and the computer can have different versions of
`cingulate-grant`.
Display every row, listed computer and duration. Cingulate asks Connected Devices
for computer names; missing names, unavailable reads, and timeouts never hide a
computer. Since 0.70.0 a Fonso's row carries its name from Agents and Projects
(`name_source: "directory"`), and a bot's or saved key's row the name its guard
filed (`"guard"`). A missing name, or one with hidden characters, shows as the
ID with `name_source: "unknown"`. Since 0.76.0 a computer keeps the name the person
gave it: hidden characters are taken out and a name of more than 64 characters is
shortened. Treat `name_source` as open text. Project holders still show their IDs,
which are folder paths. **A path can hold any character except NUL, so make control,
direction, line-break and zero-width characters visible before you draw one**; the
served `prompt` has U+FFFD in their place (0.76.0). The generic title uses the rendered title, and the short prompt
and facts summarize the same card. Since 0.73.0, the served `prompt` says what the card is about, so that
cards with the same title can be told apart in a list: "cedar-bot in example-org/repo-00: read, change
and send. For Cedar, on Studio.", or "37 permissions for 1 Fonso, on 2 computers." Since 0.77.0 a card that
adds only one or two rights to change or send names them: "cedar-bot in example-org/repo-00: Start test
runs. For Cedar, on Studio." After 0.90.0 it says "For the project garden" where it said "For garden", which
could be a Fonso's name. It's a line for a person, at most 300 characters long. It isn't signed and its wording may change, so never parse or
compare it; what the person approves are the rows. The options are `approve` (grant) and
`decline` (decline). Decline is the default, `onExpiry` is deny, and no partial
approval is offered.

To decline, send `elicitationId`, `choiceId: "decline"` and the feature, with
no signature. To approve, send `choiceId: "approve"` and
`grantSignature: {signer, signature_b64url}` with the ID and feature. `signer` is
the device's approval-key fingerprint (64 lowercase hex characters). Sign the
RFC 8785 envelope `{kind: "fleet-signature/v1", record_digest, signer}` from
`cortexkit-fleet-records` 0.2's `signing_input(record, signer)` with the device
signer, not the record bytes directly. Send the signature as unpadded base64url
(DER P-256 ECDSA up to 72 bytes, or raw 256-byte RSA-2048). The device
asks the person to "Verify it's you" (for example with biometrics or a password) before
signing; Cingulate does not call `operator.confirm`. A malformed `grantSignature`
returns `elicitation_invalid_answer` and leaves the card pending. If another card
with the same permission was approved before, the approval refuses
`elicitation_request_conflict` and the card stays open; it can only be declined. New
cards can't get into this state. Cingulate checks
only the shape; the enforcing guard verifies the container.

A permission's time runs from the filing, so it can end while its card is still open.
Since 0.76.0 approving it then refuses `elicitation_expired`, and nothing is signed or
sent. This holds for every card that approves permissions, an automation's install card
included. **On a card that is still open, this refusal is about the choice and not about
the card: keep the card and its other choices.**

The same answer sent again returns `alreadyAnswered: true`, since 0.76.0 also after the
card's end, so an app that lost the reply still learns that its answer was taken. A
first answer after the end refuses `elicitation_expired`.
See the [requester contract](consent-requester-v2.md#grant-cards-0450) and
the [served examples](../../test-vectors/grant-card-v1/README.md), including the
[automation and secret card samples](../../test-vectors/grant-card-secrets-v1/README.md).

### Who verifies a signature (0.76.0)

Approvals knows no device's approval key. It checks that an answer's signatures and
digests have the right form and belong to the card, and refuses others with
`elicitation_invalid_answer`; the same bytes will never be accepted then. After
`ok: true` the answer counts, and an app has nothing to repeat, also when its key isn't
registered on that computer at the moment.

Whoever acts on the answer verifies it: the guard of a record, Connected Devices for
records that go to other computers, and the vault for its envelope. So a wrong signature
in the right form is recorded here and refused there. The Permissions page shows what
became of a shared permission on each computer.

Since 0.78.0 there is one exception: on an ordinary card, Approvals verifies the
signature of a choice that requires "Verify it's you". Since 0.80.0 it also refuses
there a signature made with a tap where that isn't enough. See
[Signed permissions on an ordinary card](#signed-permissions-on-an-ordinary-card-0780).

Only a settings card opens again when its signature can't be verified: see
[Config-plan approvals](#config-plan-approvals-0210).

### Alternative and batch grant cards (0.55.0)

Declare `grant-card-alternatives` for alternatives and `grant-card-batch` for
batch cards (and `grant-card-batch-64` beside it once the app can review and sign up to 64
records on one card instead of 32; 0.100.0), in addition to `grant-card` and the existing `grant-card-secrets`
and `grant-card-groups` as required by any entry. An older reader sees no list
record or watch item, even on removal. Get refuses `elicitation_not_found` and
answer refuses `elicitation_grant_card_required`, as for other missing grant
features. The single-record card is unchanged.

On an alternatives card the served body is `grant: {alternatives:
[{record_b64url, payload_b64url, card}], local_choices?, local_statement_b64url?, hour?}`.
On a batch it is `grant: {records: [{record_b64url, payload_b64url, card}]}`.
Both arrays stay in filing order and carry the ordinary rendered `card` on
each entry, not on `grant` itself. On a batch show every row with the computers
on its record. The shared decision picks the title. For `keep_existing`, use
“Keep what your bots can do today?” only if every row in the batch has
`subject.kind: "bot"`; otherwise use “Keep these permissions?”. The options are
`approve` ("Approve") and `decline` ("Decline").

On an alternatives card an offered option has one of these IDs, in this order:

| ID | `label` | `detail` |
| --- | --- | --- |
| `once` | Once | Covers only this Fonso, not its workers. |
| `session` | For a day | Covers only this Fonso, not its workers. |
| `grant:<grant_id>` (hour, prepared or [from the yes](#a-permission-for-an-hour-from-the-yes-0920)) | For an hour | Covers only this Fonso, not its workers. |
| `grant:<grant_id>` (lasting) | Until you revoke it | Covers only this Fonso, not its workers. |
| `grant:<grant_id>` (lasting with workers) | Until you revoke it | Covers the Fonso and all its workers. |
| `decline` | Decline | Absent |

Match by ID, never by order or label. The backed options also carry `grant_id`,
`duration` (`hour` or `lasting`), and boolean `workers` on the option itself.
Each affirmative option has `effect: "grant"`; decline has `effect:
"decline"`. Decline is always the default and expiry denies access.

For `grant:<grant_id>`, send `grantSignatures: [{grant_id, signer,
signature_b64url}]` with exactly one entry for the chosen record. Sign the
record with the same signing input and formats as for a single grant card. For
batch `approve`, send
[one signature for the whole card](#one-signature-for-a-whole-card-0750). Decline
carries no signatures, not even an empty array. On `grant:<grant_id>`, a missing,
extra, malformed or wrongly bound entry refuses `elicitation_invalid_answer`,
leaving the card pending. Cingulate does not verify the signature. The device asks for "Verify it's
you" once for the card, however many records it holds. If the person cancels, send
no answer.

For `once`, `session` or `hour`, paired devices sign the canonical
`ck-secret-use-envelope/v1` for the one unchanged `ck-secret-use-statement/v4`
in `local_statement_b64url`, using the fleet consent-key fingerprint and expiry
rules under [signed secret-use answers](#signed-secret-use-answers-and-fleet-statements-0550).
Send `secretUseAnswer: {decision: "allow", duration, items: [{request_id,
decision: "allow"}], envelope_sha256}` plus top-level `envelope_b64url`
(at most 16,384 decoded bytes) and `signature_b64url` (at most 72 decoded
bytes, DER P-256). Cingulate checks the envelope, statement digest, selected
duration and route's device, not the signature. The verified local Desktop
uses the unsigned route and sends only the card ID, choice and features.
No `grantSignatures` are allowed on a local choice. See the
[filing and requester contract](consent-requester-v2.md#alternative-and-batch-grant-cards-0550).

### A permission for an hour from the yes (0.92.0)

The card of a main agent offers "For an hour" as a signed permission like "Until you
revoke it": it covers the Fonso in all its chats on that computer, without its workers,
and other computers see it and can revoke it. If the vault prepared its record with the
question, the hour would run while the card waits. So the card has `grant.hour` instead,
and your app builds the record when the person allows it:

```json
{"hour": {"grant_id": "39393939393939393939393939393939", "from": "37373737373737373737373737373737"}}
```

`grant_id` is the id of the new record. `from` is the grant id of the alternative on this
card that lasts until it's revoked, for the Fonso without its workers. The option looks
like that of a prepared hour: its id is `grant:<grant_id>`, with `duration: "hour"` and
`workers: false`. There is no `card` for it: it allows the same as the alternative that
`from` names.

1. Take the time of the yes by the computer's clock, as described under
   [the computer's time](#the-computers-time-0720): `servedAtMs` plus
   what a steady clock has counted since then.
2. Build the record and its payload from the alternative's own bytes, which you have
   checked like every other alternative, with `hour_grant` from `cingulate-grant` 0.6.8.
   The time, the id, the end and the payload's digest are new, all else stays. The hour
   and the delivery end exactly 3,600,000 ms after the yes.
3. Sign that record and send:

```json
{"elicitationId": "el_1", "choiceId": "grant:39393939393939393939393939393939",
 "clientFeatures": ["…", "grant-hour"], "issuedAtMs": 1700000300000,
 "grantSignatures": [{"grant_id": "39393939393939393939393939393939", "signer": "…", "signature_b64url": "…"}]}
```

Send `issuedAtMs` only for this choice. Approvals builds the same record from it.

A time that can't be right gives `{"ok": false, "code": …, "elicitation": {…}}`. The card
is still open and comes back with the computer's time, so the app can ask for a new
signature:

| `code` | Meaning |
|---|---|
| `signed_before_card` | The yes is dated before the question. The device's clock is wrong. |
| `signed_ahead` | The yes is dated more than 120 seconds ahead of the computer. The device's clock is wrong. |
| `hour_over` | The answer arrived when its hour was already over. |

**After a lost reply, send the same bytes again.** They give `alreadyAnswered: true`, also
when the hour is over. Another time or signature gives `code: "conflict"` with the settled
card, for example when two devices allowed it at once; the first one counts.

Only offer Decline if the card contradicts itself: `from` names no such alternative, the
new id stands on the card already, the option is missing or differs, or the card also has
a prepared hour.

Declare `grant-hour` in `clientFeatures`. Approvals advertises `grant-hour/v1`. Without
the feature, list, watch and get serve the card unchanged, and Approvals takes only
Decline. Alfonso Desktop up to 0.2.2 shows no button at all then, because it refuses a
card with a member that it doesn't know. So the vault files such a card only when every
app that the person uses declares the feature.

[Samples](../../test-vectors/grant-hour-v1/README.md) on all three routes.

### One signature for a whole card (0.75.0)

A person who sees all permissions of a card in one place checks once, and the
device signs once. This holds for a batch card and for an
[automation's install card](#one-signature-for-an-install-card-0750) when
approving it signs 2 to 64 things (32 before 0.82.0).

**Send `grantListSignature` only when the card says `signatureList: true`.** Every
pending card with a choice that takes one signature for 2 or more things carries
`signatureList`, `true` or `false`, at its top level: in `consent.get`,
`consent.list_pending` and the items of `consent.watch_pending`. Without this the app
would learn from a refused answer, after the person has verified who they are, that
the computer doesn't take one signature yet.

| `signatureList` | What the app does |
|---|---|
| `true` | Offer the approval, and send one signature. |
| `false` | Offer no approval of this card. Say that CortexKit on that computer has to be updated. Keep "Decline". |
| missing, on a pending card with 2 or more things to sign | An older Approvals. The same as `false`. |
| missing, on any other card | Nothing. A card with one thing to sign, and a card that is settled, never has the member. |

It is `true` only when every module on that computer that has to read the signed list
lists `signature-list/v1` in the service's module list: the guard of each record (its
`issuer`), the vault if the card needs its envelope, and Connected Devices, which
checks every shared record before it hands it on. If Approvals can't read the module
list, or not in time, the card comes with `false`.

**An update of one of these modules sends no `changed` item.** Read the card again when
its page opens or comes to the front, and after "Check again". `consent.list_pending`
with `if_revision` notices such an update. Take the member only from these reads: the
card inside a reply to `consent.answer` doesn't have it.

`consent.answer` accepts `grantListSignature` whatever the member said. There is no
feature name for `clientFeatures`. Programs on the same computer can also find
`signature-list/v1` in Approvals' own `capabilities.provides`. It says that Approvals
takes the list, not that the other modules do.

**Before "Verify it's you" the person has to see every permission of the card**, in
the app's own rendering of the signed payloads. If the app can't read one record,
the whole card counts as unreadable: offer only Decline.

The device signs one list. `cortexkit-fleet-records` 0.2.2 builds its text
(`list_signing_input`), the canonical JSON of:

```json
{"digests":["<sha256>","<sha256>"],"kind":"signature-list/v1","signer":{"fingerprint":"<64 hex>","key":"device"}}
```

`digests` holds the SHA-256 of the exact bytes of each signed thing, as lowercase
hex in strictly ascending order. For a record these are the decoded bytes of
`record_b64url`. Hash those bytes, never a document built again from them. The
key and the form of the signature are the same as for a single record: P-256 as
low-S DER, or RSA-2048.

Send it with `choiceId: "approve"`, as a closed object, once for the card:

```json
"grantListSignature": {"signer": "<64 hex>", "digests": ["<sha256>", "<sha256>"], "signature_b64url": "…"}
```

`signer` is the key's fingerprint as text, as in `grantSignatures`. Approvals
compares the list with the stored card. It has to hold the digest of every record
of the card, and on a batch card nothing else. Approvals doesn't verify the
signature; the guard that enforces the permission does.

Each of these refuses `elicitation_invalid_answer`, names the member and leaves the
card pending:

- fewer than 2 or more than 64 digests, one that isn't lowercase SHA-256 hex, or
  a list that isn't strictly ascending (so also a digest that is there twice)
- a record's digest that is missing, or a digest too many
- an unknown member, or a malformed `signer` or `signature_b64url`
- `grantListSignature` together with `grantSignatures`
- `grantListSignature` on a decline, on alternatives, on a card or choice that
  signs one thing, or on any other kind of card

A choice that signs one thing keeps its member: `grantSignature` on a card
with a single record, `grantSignatures` with one entry otherwise.

Sending the same answer again returns `alreadyAnswered: true`. Another signature
or another list is another answer, and returns `conflict`.

**(0.82.0) `grantSignatures` is refused on a batch `approve`** with `elicitation_invalid_answer`:
the message names `grantListSignature` and says that the app has to be updated. Nobody is asked
to "Verify it's you", the card stays pending and the outbox stays empty. Sending both
`grantSignatures` and `grantListSignature` is refused. See the [batch samples](../../test-vectors/grant-card-batch-v2/README.md).

## Flow-install secret approvals (0.13.0)

`flow-install-secrets/v1` lets one install card approve a flow and its vault
secrets together. Phone projections carry `flowInstall.flow_identity` and
`flowInstall.secrets: [{request_id, statement_b64url}]`; nested keys and statement
bytes are unchanged from core's filing. `flowInstall.flow` is still the existing
flow name. Decode and show the vault statements verbatim alongside the install
card: the identity is the installed flow version, not an agent scope. The
statement domain is `ck-secret-flow-statement/v1`, with only `version` offered.
The [requester contract](consent-requester-v2.md#flow-install-secret-approvals-0130)
describes the closed shapes and filing refusals.

The same `secret_use` gate applies: a paired phone or desktop, or the
[trusted Alfonso desktop](#desktop-vault-approvals-0320) with
`clientFeatures: ["secret-use-approval"]`. Other callers cannot read or answer,
even to decline. List/get/watch and pruned watch-removal ids are filtered
identically. Plain `flow_install` cards are unchanged.

On a paired route, for an install/grant choice, sign one `ck-secret-use-envelope/v1`
and submit it to the vault as for `secret_use`. The phone still asks for
"Verify it's you" (biometric or device passcode). Then answer the card with the same
`envelope_b64url`. Use the card's grant option id as `choiceId`; it need not be
`allow`. The envelope must have `decision: "allow"`, `duration: "version"`,
`grant_expires_at_ms: 0`, and the answering device's fingerprint. All existing
canonical, closed-shape, integer and statement-digest envelope checks apply.
Items must be **exactly every** card `{request_id, statement_sha256}` pair, each
once, in any order. Subsets, extras, duplicate items and another device's envelope
are refused without recording anything. Unlike agent secret-use approvals,
partial approval cannot install a flow. A decline option needs no envelope.

`expiresAtMs` is the earlier of the filed expiry (if present) and the earliest
statement expiry. No filed expiry is normal; statements can live up to 24 hours.
On deadline the card expires denied, never installs, regardless of filer policy.
Answers and retries at or after deadline refuse `elicitation_expired`.
For answers on paired routes, `secretUseAnswer` records duration `version`, all
item decisions and the exact envelope hash; `answeredDevice` records the device
fingerprint. Same choice and
same bytes return the recorded answer; any other valid binding or choice
conflicts. Cingulate does not verify the signature or release secrets: the vault
does. [Generated filing, phone, answer and refusal vectors](../../test-vectors/flow-install-secrets-v1/README.md)
pin the contract without changing older corpora.

### Saved-key and connection statements (0.48.0)

`catalog.list` advertises `flow-install-entry-statements/v1` for cards whose
`flowInstall.secrets` can carry two additional closed statement kinds:
`ck-secret-flow-credential-statement/v1` has `credential: {id, incarnation, name}`
in place of `secret`, and `ck-secret-flow-connect-statement/v1` has
`connect: {connect_ref, name, provider}` instead. These nested fields are strings;
the vault owns their identifier grammar. Both kinds are local (no
`asking_member_id`) and use the v1 login or API-key `use` shape and `version`
duration. The [requester contract](consent-requester-v2.md#saved-key-and-connection-statements-0480)
details the shared grammar and rules for mixed cards.

Declare `flow-install-entry-statements` **and** `secret-use-approval` in
`clientFeatures` on list, get, watch and answer. A card with any new entry is
hidden from readers without the new feature, including pruned watch-removal ids.
Get returns `elicitation_not_found`; even a decline refuses with
`elicitation_secret_use_approval_required`. Cards with only existing entries
are unchanged. For home statements, paired and trusted local desktop rules,
the envelope, its `version` duration and recorded hashes are unchanged. See
[fleet statements](#fleet-flow-install-statements) for the v2 rules.

Show each entry's name with “Saved key” or “Connection”; show the provider for
a connection. Use the existing API-key layout for host, path and methods. See
[Consent card text](consent-card-text-v1.md#flow-install-secret-entry-text) and
the [served samples](../../test-vectors/flow-install-entry-statements-v1/README.md).

### Automation install grant entries (0.51.0)

`catalog.list` advertises `flow-install-grants/v1` for install cards whose
`flowInstall.secrets` entries can carry the vault's prepared grant in place of a
statement: `{request_id, grant: {record_b64url, payload_b64url, rows}}`. The
record and payload are the vault's unsigned `fleet-grant/v1` record and its
one-row [grant-payload/v2](grant-payload-v2.md) payload, unchanged. `rows` is
the row rendered by the published `cingulate-grant` renderer, with computer
names from Connected Devices as on [grant cards](#grant-cards-0450): the secret
or saved key, its `destination_line`, and `methods` where the row has them. The
automation, its version and its computer come from the holder and are the same
on every row. The served rows are a convenience: render the rows yourself from
the payload with `cingulate-grant`, and you may refuse a card whose served rows
differ. What the person approves is what the signature covers.

The signature also covers when the permission ends and which other permissions it
takes the place of. **Show both, from the payload's `expires_at_ms` and `replaces`**,
as on a grant card. Since 0.76.0 `grant` also carries them beside `rows`:
`expires_at_ms` only if the permission ends, and `replaces` only if it isn't empty. The
[requester contract](consent-requester-v2.md#automation-install-grant-entries-0510)
lists the filing checks.

Declare `flow-install-grants` with `secret-use-approval` on list, get, watch
and answer, and also `flow-install-entry-statements` when the card has
statement entries too. A reader without them doesn't see the card: list and
watch omit it, including its removal id after pruning; get returns
`elicitation_not_found`; and answer, even a decline, refuses
`elicitation_flow_install_grants_required`. The paired phone, the paired desktop
and the trusted local desktop can answer. Ship the reader before Approvals
advertises the capability, since Automations files grant entries only after it
does. Until a desktop has a registered approval key, show these cards with
Decline only.

To approve, choose the card's grant option. If the card has 2 or more things to
sign, send [one signature for all of them](#one-signature-for-an-install-card-0750).
With one grant entry and no fleet statement, send `grantSignatures:
[{grant_id, signer, signature_b64url}]` with that entry's signature. Make it like
a grant card's `grantSignature`: sign `signing_input(record, signer)` for the
device signer, as P-256 low-S DER or RSA-2048. Either way the person passes "Verify
it's you" on the device once. New cards
with grant rows cannot carry home statements. A missing, extra,
repeated or malformed signature refuses `elicitation_invalid_answer`, and the
card stays pending. A decline carries no signature. Approvals checks only the
signatures' shape and queues one signed container per grant for the fleet
records publisher; the guard that applies a container verifies it. See the
[served samples](../../test-vectors/flow-install-grants-v1/README.md).

#### One signature for an install card (0.75.0)

[One signature for a whole card](#one-signature-for-a-whole-card-0750) also holds for
an install card with at least one grant entry and 2 or more things to sign:

- each grant entry's record, and
- the vault's approval envelope, if the card has at least one
  [fleet statement](#fleet-flow-install-statements) (a connection or a bound
  credential).

**All connections go into one envelope**, `ck-secret-use-envelope/v1` with one
`items` entry for each fleet statement of the card. Its digest is the SHA-256 of the
bytes in `envelope_b64url`. So a card with two keys and three connections has three
signed things.

Before "Verify it's you" the person has to see every line of the card: each key with
where it is sent, and each connection. Then:

1. Build the envelope, and the list with the digests of all records and of the
   envelope. Sign the list once.
2. Send `secret.approve` to the vault with `envelope_b64url`, the list as `digests`
   and the signature as `signature_b64url`.
3. Send `consent.answer` with the card's grant option and `grantListSignature`, with
   the same `digests` and the same signature.

Approvals never sees the envelope, so it can't compare its digest. It checks that a
card with fleet statements has exactly one digest besides the records', and a card
without them none. Anything else refuses `elicitation_invalid_answer`, as do the
other cases listed for a whole card.

A card with one grant entry and no fleet statement has one signed thing and keeps
`grantSignatures`. A card with only fleet statements has no records, so its answer
carries no signature at all. See the
[samples](../../test-vectors/flow-install-grants-v2/README.md).

**(0.82.0)** The same refusal holds on an install card's approval too, and one grant
entry plus a fleet statement are two things to sign.

#### Fleet flow install statements

`catalog.list` advertises `flow-install-fleet-statements/v1` for cards whose
`flowInstall.secrets` may contain `ck-secret-flow-connect-statement/v2` or
`ck-secret-flow-credential-statement/v2`. Render these like their v1 counterparts;
they add only `"mode": "fleet"` and keep `durations: ["version"]`. A card cannot
mix home statements with fleet statements or grant rows in a new filing.

Include `flow-install-fleet-statements` with `secret-use-approval`,
`flow-install-entry-statements` and, for cards with grant rows,
`flow-install-grants` on list, get, watch and answer. Without the fleet feature,
list and watch omit the card (including removal ids), get returns
`elicitation_not_found`, and any answer refuses
`elicitation_flow_install_fleet_statements_required`.

Before allowing the card, call `secret.approve` directly on the vault for the
fleet statements. A paired phone or Desktop signs that call with its consent
key. A trusted local Desktop can use the vault's unsigned local confirmation
path. It is the vault, not Approvals, that decides whether to grant the
connection or credential. Do not copy the vault approval into `consent.answer`:
on every route, Allow and Decline both omit `envelope_b64url` (`invalid_params`
if present). On a card that also has grant rows, both calls carry
[the same one signature](#one-signature-for-an-install-card-0750). A card with only
fleet statements needs neither signatures nor an envelope in its answer. Decline
carries no signatures.

## Forwarded secret statements v2 (0.13.1)

`secret_use` and secret-bearing `flow_install` cards may carry v2 statements:
the v1 statement plus `asking_member_id` (`fed-computer:` and 32 lowercase hex
characters), with `v` set to `ck-secret-use-statement/v2` or
`ck-secret-flow-statement/v2`. They mean an agent or flow on that paired
computer asked, and the home vault named by `member_id` will serve the grant.
Statement bytes reach the phone unchanged, and answering is identical: the same
envelope, with each item's `statement_sha256` over the exact statement bytes.
Cingulate accepts a card only when all its statements share one asking computer
(or none has one) that differs from `member_id`. [secret_use](../../test-vectors/secret-use-approval-v2/README.md)
and [flow install](../../test-vectors/flow-install-secrets-v2/README.md) cards
are generated from the vault's own v2 vectors and pinned byte for byte.

## Extended secret statements v3 (ck-cingulate 0.16.2)

The statement domains `ck-secret-use-statement/v3` and
`ck-secret-flow-statement/v3` carry extended scopes for local and forwarded
requests. `asking_member_id` is absent locally and present for forwarded requests,
with the same grammar and serving-vault exclusion as v2. Legacy scopes still use
v1 locally and v2 when forwarded.

For v3, `agent_api_key` carries `use: {rules: [{host, path_prefix}, ...], location}`;
flow API keys also carry sorted `methods` beside `rules`. Each rule has both
string keys, with `""` for no prefix. `site_login` carries `use: {origins: [...]}`.
Cingulate refuses kind/shape or version/shape mismatches and unknown or mixed
fields. It also checks [scope readability at filing](consent-requester-v2.md#scope-checks-at-filing-ck-cingulate-0285);
the vault owns host grammar, public-suffix policy and scope matching.

(0.78.0) In every version of the use and flow statements, a rule or the flat
single-host form may carry `port`, and `host` may be an IP address. A missing port
means 443. **Always show the port: it is part of what the person allows.** Write a rule
as `<host>[:<port>]<path_prefix>`, with an IPv6 address in brackets:
`nas.home.example:8443/api`, `192.0.2.10`, `[2001:db8::1]/v1`. `Rule::text` of
`cingulate-statements` gives this text, and `destination_line` on grant cards uses it.
An app whose reader doesn't know `port` can't read such a card; the person then
answers on another device. Cingulate advertises `secret-rule-port/v1`. The rules are in
[grant-payload-v2](grant-payload-v2.md#ports-and-ip-addresses-0780), and there are
[samples](../../test-vectors/secret-rule-port-v1/README.md).

Render rules and origins in their canonical signed order. Show all hosts and
prefixes, or the first few plus "and N more"; preserve wildcard spelling such as
`*.x.test`. Never display the first entry as though it were the entire scope.
Cingulate supplies no scope-derived text or labels: it relays the statement bytes
unchanged, so scope rendering remains the phone's responsibility.

Approval envelopes, statement digests, signatures and the recorded
`envelope_sha256` are unchanged. See the
[pinned v3 samples](../../test-vectors/secret-statements-v3/README.md) and the
[requester contract](consent-requester-v2.md#extended-secret-statements-v3-ck-cingulate-0162)
for closed shapes and reserved flow-id tags.

## Signed secret-use answers and fleet statements (0.55.0)

Declare `clientFeatures: ["secret-use-approval", "secret-use-envelope"]` for
the signed-statement route and for fleet cards. Cingulate advertises
`secret-use-envelope/v1`; fleet statement decoding is advertised separately as
`secret-use-statement-fleet/v1`.

Before the person presses Allow, choose the route from the filing vault's mode
and Cingulate's `secret-use-envelope/v1` capability. Never choose it only after
`secret.approve` times out. On the signed route, sign the exact canonical
`ck-secret-use-envelope/v1` bytes with the device's Connected Devices consent
key, then answer directly with top-level `envelope_b64url` and
`signature_b64url` (not a nested `secretUseAnswer` input). Do not call
`secret.approve` first on this route. The signature is ECDSA P-256 DER over those
exact bytes and at most 72 decoded bytes; the envelope is at most 16,384 decoded
bytes. Both members are required together.

Cingulate checks the envelope digest and every statement binding but does not
verify the signature. A malformed member, wrong statement digest, envelope from
another statement or card, or oversize value refuses
`elicitation_invalid_answer`, leaving the card pending. The signed answer's
readback adds `secretUseAnswer.envelope_b64url` and
`secretUseAnswer.signature_b64url`. The filing vault reads those bytes from its
own Cingulate through the requester fields documented in the
[requester contract](consent-requester-v2.md#signed-secret-use-answers-and-fleet-statements-0550).

**Cingulate's acceptance is not the vault's acceptance.** The vault verifies the
key, fingerprint, pairing and current mode. A refusal grants nothing and
produces a fresh pending card while the old card remains answered;
`secret.use` still answers `approval_required`. A phone or paired Desktop must
be paired directly with the filing computer; Connected Devices relays nothing
through another computer. The trusted local Desktop supplies no envelope or
signature, and its `consent.answer` grants nothing by itself. It first commits to
its own vault with an unsigned `secret.approve` after "Verify it's you", which
writes the grant and closes the vault's card. Then it sends the choice-only
answer, which closes the card here. The vault voids a choice-only allow that
arrives without that commit and files a fresh card. Legacy envelope-only phone and
paired-Desktop answers also remain unchanged and expose no raw answer members.

Fleet versions are `ck-secret-use-statement/v4` for agent secrets and
`ck-secret-local-use-statement/v2` for local programs (the local v1 shape).
Local v2 accepts SSH signing just like local v1: decode `program: "ssh"`,
`use: "ssh_sign"`, `target` and `key` the same way, with no `secret`, `expects`,
`undoable` or `purpose`. Both fleet versions require `mode: "fleet"`, omit
`asking_member_id`, and set `member_id` to `fed-computer:` plus the issuing
computer's 32 lowercase hex Connected Devices static-key fingerprint (the first
16 bytes of SHA-256 of its X25519 public key). This identifies a federation
member, not a machine ID. The vault files these only when Cingulate
advertises `secret-use-statement-fleet/v1`. Only `reserved:claustrum` may file
fleet statements; a fleet filing from another requester is refused with
`elicitation_requester_refused`.

A fleet v4 statement may list only `once`, `session` and, since 0.87.0, `hour` in `durations`. A fleet
local v2 statement (sudo or SSH) must offer exactly `["once"]`; Cingulate refuses
other durations at filing. Legacy statement versions keep their existing duration
rules, including `hour` for v1 SSH.

(0.56.0) A v4 statement's `use` is exactly the `use` a v2 or v3 statement would
carry for the same saved secret; only `v`, `mode` and `durations` differ. A
single-destination API key has the flat `{host, path_prefix, location}`, with
`path_prefix: ""` when the key has no prefix, and a single login origin has
`{origin}`. A key saved with rules has `{rules: [{host, path_prefix}, ...],
location}` and a multi-origin login has `{origins}`, both sorted. Render both
families on a v4 card as for the older version that uses that form.

#### Signing in with a saved login (0.87.0)

A yes to a saved login can also cover pressing the website's sign-in button, so that
the person isn't asked a second time. Both signed forms can say it:

- **A `ck-secret-use-statement/v4`** has `"sign_in": true`. It stands only in a statement
  whose `secret.kind` is `site_login`, never with `false`. This is what "Once" and "For a
  day" sign, and a worker's card has nothing else. `cingulate-statements` reads it since
  0.3.0, as `AgentSecret::sign_in`.
- **A row of a `grant` card** has the action `sign_in`, "Sign in with this login", instead
  of `use`. See [grant-payload-v2](grant-payload-v2.md#signing-in-with-a-saved-login-0870).

On one card both always agree. **Say it on the card** in either case, for example "Sign in
with this login" where "Use this secret" stood, and declare `secret-sign-in` in
`clientFeatures` in addition to the card's own features. Approvals advertises
`secret-sign-in/v1`.

Without the feature, list, watch and get serve the card unchanged, and Decline works. Any
other answer refuses `elicitation_invalid_choice`, and the card stays open. An app that
reads what it signs in full already refuses the unknown member or action, so it offers
only Decline. Then say that the app needs an update.

[Samples](../../test-vectors/secret-sign-in-v1/README.md) on all three routes.

### An hour from the yes (0.87.0)

A worker that wants to use a saved secret gets a `secret_use` card. On a computer that
shares permissions, its v4 statement may list `hour` in `durations`, beside `once` and
`session`. The hour starts with the person's yes, however long the card has waited.

The answer has the form of `once` and `session`, with `duration: "hour"` and
`grant_expires_at_ms` = `issued_at_ms` + 3,600,000 in the envelope. `issued_at_ms` is the
moment of the yes.

Declare `secret-hour` in `clientFeatures` in addition to the card's own features.
Approvals advertises `secret-hour/v1`. Without the feature, list, watch and get serve the
card unchanged, and Decline works. Any other answer refuses `elicitation_invalid_choice`,
and the card stays open. An app that reads what it signs in full already refuses the
unknown duration, so it offers only Decline. Then say that the app needs an update.

[Samples](../../test-vectors/secret-hour-v1/README.md) on all three routes. For the card
of a main agent, `local_choices` could also contain `hour` from 0.87.0 to 0.91.0. No
vault has sent that, and it is refused now.

### A program with a saved password (0.97.0)

A program can read a saved password from its standard input. Each run asks
again, and a yes to it never creates a lasting permission. It is a `secret_use`
card with the same answer and device rules as sudo. Both
`ck-secret-local-use-statement/v1` and its fleet form `/v2` can carry it;
`cingulate-statements` 0.5.0 reads it as `LocalProgram::File`.

The statement has `program: "file"`, `use: "program_input"`, a `secret` of kind
`agent_api_key`, and `durations: ["once"]` in both versions. It has `workdir`,
`purpose`, `expects` and `undoable`, but no `command`, `target` or `key`.
`member_id` is the computer whose vault asks and where the program runs, so there is never
an `asking_member_id`. The closed `run` has just `path`,
optional `file`, `sha256` and `args`. `path` is the path in the command, and
`file` is the resolved path, present only when it differs. The SHA-256 belongs
to the resolved file. A different way of passing a password is not `program_input`.

| Member | Rule |
|---|---|
| `scope.kind` | `head` or `worker`. |
| `run.path`, `run.file`, `workdir` | Absolute, 1 to 1,024 UTF-8 bytes, no `.` or `..` part. On Windows either slash separates parts. `run.file` cannot equal `run.path`. |
| `run.sha256` | Exactly 64 lowercase hex digits. |
| `run.args` | An array of 0 to 64 strings totaling at most 2,048 UTF-8 bytes. An empty string is allowed. |
| Paths and arguments | No controls, format characters, line or paragraph separators, default-ignorable characters, U+2800, or spaces other than U+0020. Read them with the same fixed rules as `cingulate-statements`, without repairing or normalizing the signed text. |
| `purpose`, `expects`, `undoable` | As for sudo. |

Show what the program receives, for example:

| Part | English |
|---|---|
| Title | Cedar wants to run restic on Studio |
| Line below | restic gets the password named “restic-repo”. CortexKit can't check what restic does with it. |
| Program | `/opt/homebrew/bin/restic` |
| Actual program file | Only if there is a `file`: `/opt/homebrew/Cellar/restic/0.20.0/bin/restic` |
| Arguments | A separate line for each argument. If there are none: “Arguments: none”. |
| Folder | `/home/alice` |
| Computer | Studio |
| The Fonso's words, expected, can be undone | As on a sudo card. |
| Buttons | Allow once, Don't allow |

Use `ProgramRun::name()` in the title and `ProgramRun::argument_lines()` for the
arguments. An argument stands as it is, unless it is empty or contains a space or `"`. Such
a one stands in double quotes, with `\"` and `\\` for the quotes and backslashes inside.
One empty argument is `""`, not “none”. Do not join the lines
with spaces or show the checksum. For presence confirmation, use the same
“Verify it's you” flow as sudo. The card waits at most ten minutes, and a signed
fleet `once` envelope ends 600,000 ms from its `issued_at_ms`.

Declare `secret-program-input` in `clientFeatures`, in addition to
`secret-use-approval` and `secret-use-envelope`. Approvals advertises
`secret-program-input/v1`. With the card's other required features but without
this one, list, watch and get serve the card unchanged, and Decline works.
Any other answer refuses `elicitation_invalid_choice` and leaves it open.
If the app cannot read the program, only offer Decline and say the app needs an update.

History says “Used by restic on Studio”, with the same rows for Program, Actual
program file, Arguments and Folder. It keeps the computer name from the answer for older readers; a newer
reader uses the current name when it has one. See the [samples on all three
routes](../../test-vectors/secret-program-input-v1/README.md).

#### The envelope of a fleet statement

For either fleet statement version, set the envelope's `device_fingerprint` to
the 64 lowercase hex SHA-256 of the device's consent public key, the same
fingerprint used for a `grantSignatures` signer. It is not the answering
route's 32-hex pairing fingerprint. Only `once`, `session` and, since 0.87.0,
[`hour`](#an-hour-from-the-yes-0870) are valid fleet
envelope durations: `grant_expires_at_ms` must equal `issued_at_ms` plus 600,000
ms for `once`, 3,600,000 ms for `hour` or 86,400,000 ms for `session`. The duration must still be offered
by the statement (a local v2 sudo, SSH or file statement offers only `once`).
`permanent` uses a grant alternative, not a fleet envelope. A fingerprint or expiry
that violates these rules refuses `elicitation_invalid_answer`. Cingulate checks
the fingerprint's shape, not whether the vault trusts that key. Legacy envelope
rules and the unsigned Desktop path do not change.

(0.57.0) On a fleet card, `allow` requires both `envelope_b64url` and
`signature_b64url`. The filing vault grants a fleet statement only after
verifying the device's signature, so an `allow` whose envelope covers any fleet
statement but carries no `signature_b64url` refuses
`elicitation_invalid_answer` ("a fleet secret-use answer requires
signature_b64url") and leaves the card pending; sign the envelope and answer
again. `decline` still needs neither member, and forwarded-mode statements keep
the envelope-only route.

Without `secret-use-envelope`, list and watch hide fleet cards, get refuses
`elicitation_not_found`, and answer refuses
`elicitation_secret_use_envelope_required`; older statement versions remain
visible under their existing rules.

Render the fleet statement's issuing computer from `secretUse.computer`:
`{member_id, machine_id?, short_id, name, name_source, clash}`. `member_id` is
the full federation member from the statement, not a machine ID. Cingulate
matches its fingerprint against the local and paired Connected Devices rows.
Only a matching row supplies `machine_id`; a reader may compare that field to
the machine ID of the computer serving the card. `short_id` is the shortest
unique fingerprint prefix on the card, at least eight characters. A fleet
secret-use card has one issuing computer, so `clash` is `false`. A listed name
has `name_source: "paired"`. If no row matches, `machine_id` is omitted and the
name is `Unknown computer ‹short_id›` with `name_source: "unknown"`. A matching
row with no name also uses the unknown name but still supplies `machine_id`.
Continue to render every
statement's signed scope; the computer name supplements rather than replaces
that rendering. See the
[fleet statement samples](../../test-vectors/secret-use-fleet-statements-v1/README.md)
and [signed-answer samples](../../test-vectors/secret-use-envelope-v1/README.md).

## Config-plan approvals (0.21.0)

Declare `clientFeatures: ["config-plan"]` on list, get, watch and answer once your app
renders every member described here. The [config-plan v3
samples](../../test-vectors/config-plan-v3/README.md) are a good test for that.
Before `config-plan-local/v1`, Cingulate serves these cards only to daemon-stamped
Callosum phone or App routes. Simulators and readers without opt-in do not qualify.
Without opt-in, lists omit the card, get refuses `elicitation_not_found`, and
answer refuses `elicitation_config_plan_required` (including a decline).

Since 0.77.0 a settings card can wait without a deadline: `expiresAtMs` is then
missing, as on other cards without one. Show no countdown; everything else stays the
same.

When another setting is changed before the person answers, a new card takes the
place of the open one, which becomes `withdrawn`. The new card then carries
`replaces: ["el_9", "el_7"]`: the ids of the cards it stands for, newest first, at
most 16 (0.77.0, settings cards only). A page that has one of them open can go on
with the new card. It is a different plan, so the person has to look at it again, and
a press that began on the old card must not count for the new one.

See the [samples](../../test-vectors/config-plan-waiting-v1/README.md) for both.

The card subject, its target and the “who asks” line are **CortexKit settings**, never an
agent, even if the requester route carries an agent scope. The phone renders all
recorded `old`/`new` JSON values and sources, and treats a field row's `apply` as an open string
(known: `live`, `module_restart`, `daemon_restart`, `next_supervision`,
`route_rebind`). Unknown field apply modes and `other_sections` remain visible as raw
values, not silently omitted. Nonempty `other_sections` makes the card Decline-only:
a signed `approve` is refused with `elicitation_invalid_choice` before any check of the
person, whatever the app offered, and the card stays open. (Up to 0.90.0 Approvals
left that to the app.)
`old` and `new` are the exact values that count, so Approvals doesn't change them. If
you show one, make line breaks, invisible characters and characters that turn the
direction of the text visible; `fieldTexts` has them replaced already.
The plan-level `apply` object is distinct from the field string and has a closed
transition enum. Nested plan keys retain snake_case; only the
record's top-level `config_plan` becomes `configPlan`. A card may carry
`dedupKey` beside `configPlan`, never inside `configPlan`. It is the filer's
repeat key: a reader ignores it, and it is not part of the statement the device
signs. The exact pending get result for the invented sample is:

```json
{"answerSeq":0,"configPlan":{"apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},"base_revision":"42","changes":[{"apply":"live","module_id":"example-module","new":true,"new_source":"project","old":false,"old_source":"default","path":"settings.enabled","project_id":"example-project"}],"other_sections":{"policy_changes":[{"example":true}]},"plan_digest":"fake-plan-digest"},"createdAtMs":10000,"default":"decline","elicitationId":"el_1","expiresAtMs":310000,"expiresInMs":300000,"facts":[],"kind":"config_plan","lateExecution":"notify_only","materialDamage":false,"onExpiry":"deny","options":[{"effect":"choose","id":"approve","label":"Approve"},{"effect":"decline","id":"decline","label":"Decline"}],"prompt":"Review the settings changes.","requesterLabel":"reserved:callosum","requesterName":"CortexKit settings","scope":{},"state":"pending","subject":{"label":"CortexKit settings"},"target":{"kind":"config_plan","label":"CortexKit settings"},"title":"Settings change approval","urgency":"normal"}
```

All section objects and rows are closed. The decoder refuses unknown members,
missing required members, invalid types/enums, duplicate ids and exceeded caps
as `elicitation_invalid_request` at filing, never truncating a section.

| `configPlan` member | Shape and filing caps |
|---|---|
| `plan_digest`, `base_revision` | Digest is 1–128 UTF-8 bytes; revision is a nonempty ASCII decimal string. |
| `changes` | Required 0–64 rows: `module_id`, optional `project_id` (each 1–128 UTF-8 bytes), `path` (1–1,024), `old`, `new`, `old_source`, `new_source`, `apply` (the last three strings each 1–64). Values are recorded JSON, including null/redaction, at most 4,096 serialized UTF-8 bytes each. |
| `apply` | Required `{operation, rollback_to, modules, review, rollback_programs?}`. Operation is `change` or `rollback`; `rollback_to` is a nonempty ASCII decimal string exactly for rollback, otherwise null. |
| `apply.modules` | 0–64 rows with required unique `module_id` (1–128 UTF-8 bytes), `transition` (`live`, `module_restart`, `route_rebind`, `next_start`, `daemon_restart`), booleans `whole_generation`, `waits_for_next_start`, `waits_for_daemon_restart`, `deferred_live_fields` (0–64 paths, each 1–1,024 UTF-8 bytes), and plain-text `explanation` (1–512 UTF-8 bytes). |
| `apply.review` | Required null or closed `{"supervisor_reconcile":true}`; false is refused. |
| `apply.rollback_programs` | Optional 0–64 closed rows `{module_id, input, approved_then, on_disk_now}`, allowed only for `operation: "rollback"` (even an empty array is refused on change). Module id is 1–128 UTF-8 bytes, input 1–1,024; both values are required recorded JSON including null/redaction, at most 4,096 serialized UTF-8 bytes each, as for change-row `old`/`new`. No `reason`: Callosum drops the daemon's reason before filing. |
| `affected_projects` | Optional 0–64 unique ids, each 1–128 UTF-8 bytes. |
| `policy_changes` | Optional 0–64 rows `{kind, module_id?, layer?, old, new, reason?}`. Kind is `declaration`, `subc_jsonc`, `reviewed_program` or `layer_file`. Module id (1–128 UTF-8 bytes) is required except for `subc_jsonc`, where it must be absent. |
| policy values/reason | Non-`layer_file` values use the same JSON/redaction form and 4,096-byte cap as `changes`; optional reason is at most 512 UTF-8 bytes. |
| `layer_file` policy | Required `layer` (1–64 UTF-8 bytes), allowed only on this kind. Each value is a closed `{"absent":true}` or `{"sha256":"<64 lowercase hex>","bytes":<non-negative integer>}` object. No `reason`. |
| `launch_manifests` | Optional 0–64 closed entries `{module_id, origin?, programs, program_changed_since_target?, program_changed_since_active?}`, unique by module id (1–128 UTF-8 bytes). Optional origin is 1–64 UTF-8 bytes when present, never null. Required programs is 0–16 rows `{input, old, new}`; input is 1–1,024 UTF-8 bytes; values use the same JSON/redaction form and 4,096-byte cap as `changes`. Each entry needs at least one program or flag; flag-only entries carry `programs: []` and may omit origin. |
| manifest `program_changed_since_target`, `program_changed_since_active` | Optional flags, present only as literal `true`. False, null and every other value refuse. Either or both mean the module restarts on the plan's program. |
| `other_sections` | Optional raw JSON object, at most 16,384 serialized UTF-8 bytes; present null is invalid. Nonempty means Decline-only. `not_shown` in it lists the members that Approvals left out for this app (0.70.0). |
| `files`, `safety_level`, `replaces_unreadable_settings` (0.70.0) | Optional; see [settings files, safety level and replaced settings](#settings-files-safety-level-and-replaced-settings-0700). |

`apply` shows when the change takes effect, including restarts and reconciliation.
Its explanation is literal plain text, not HTML or Markdown; whitespace is
preserved and controls U+0000–U+001F and U+007F–U+009F other than U+000A newline
are refused, as on other card explanations.
`affected_projects` names the impacted projects. `policy_changes` shows changes
to authority; `subc_jsonc` identifies the daemon's subc.jsonc policy configuration.
Word `layer_file` rows as **settings file changed; no setting changed**
because comments, formatting, same-value replacements, file creation or removal
can leave effective settings unchanged. `launch_manifests` shows changes to
programs that will run. Show `program_changed_since_target` as "Its program changed
since that version. It restarts on the program now on disk." Show
`program_changed_since_active` as "It is running an older program. It restarts on
this plan's program." `apply.rollback_programs` compares the program approved
then with the program now on disk to show which program will run on rollback.
For `route_rebind`, the module keeps running and the change counts as active only
after its connections reopen. Show "This module's open connections close and
reopen under the new settings." `next_supervision` is not a module transition;
Callosum maps the daemon's value to `next_start`.
`changes` shows field values and sources, and
`other_sections` preserves information the reader cannot yet render safely.
Approval requires rendering all these sections, not just field rows.

At least one row is required across `changes`, `policy_changes`,
`launch_manifests`, whose entries each need a program or flag, and `files`;
`replaces_unreadable_settings` also counts by itself. A program-only,
flag-only, `layer_file`-only or files-only plan can therefore have zero field rows. Restart
scope, rollback program detail, affected projects or `safety_level` alone is not a plan. Optional lists and optional row strings cannot be present null. `binding`
remains a private requester object capped at 4,096 serialized UTF-8 bytes and is
never sent to the phone; the existing frame bound is 1,310,720 bytes.
Legacy stored cards missing `apply` remain readable but are projected Decline-only;
an approval attempt refuses `elicitation_invalid_choice`.
All sections survive filing and round reopening unchanged in phone get/list/watch
and requester get/await, with nested snake_case names preserved.

Pending list records use the same projection. Phone list/get/answer readbacks
**never include the requester's opaque `binding`**. The options and default are
fixed: approve (`choose`) or decline (`decline`, default); expiry is denial.
The paired client must check the plan digest of what it rendered before asking
the person to approve, then sign the config-consent statement with its consent
key. On the phone, that is "Verify it's you" (biometric or device passcode).
Callosum owns that statement's grammar, key registration and verification.
Cingulate does not parse or verify it. The following intentionally fake bytes
show only Cingulate's transport shape, not a valid consent statement/signature:

```json
{"elicitationId":"el_1","choiceId":"approve","clientFeatures":["config-plan"],"statement":"_wABeCBub3QtSlNPTgo","signature_b64url":"AQIDBA"}
```

Include `expectedRound` with the non-negative integer round the person reviewed;
omission means 0, the first round. This member is camelCase like `elicitationId`.
Cingulate checks the round inside the transaction that records the answer,
before exact-retry and replay checks. A mismatch returns a typed answer result,
for example `{"ok":false,"code":"round_changed","detail":{"currentRound":1}}`.
Nothing is recorded. Reread the current card and ask for a new decision; never
silently resubmit a stale decision with the newer round number.

An exact retry of the current round's recorded choice and signed strings stays
idempotent (`alreadyAnswered: true`), also after the card's deadline (0.76.0). A
card that nobody answered in time refuses every answer with `elicitation_expired`.
Any other answer whose decoded statement
SHA-256 was already recorded on this card, in any round or choice, returns
`{"ok":false,"code":"statement_reused"}` without recording it. Signing the same
statement again does not make it fresh. A reopened round requires a new decision,
fresh statement bytes and a matching `expectedRound`; an omitted round on a
reopened card returns `round_changed` before the replay check. Both refusals are typed answer
results, not transport errors. Other card kinds ignore `expectedRound` if
present, just as they ignore unrelated unknown answer params.

Approve without either signed field refuses `elicitation_invalid_request`.
`statement` must be nonempty, strict unpadded base64url with at most 4,096 decoded
bytes; `signature_b64url` has the same encoding and at most 1,024 decoded bytes.
Cingulate preserves both exact strings without canonicalizing them and returns
them unchanged to Callosum on get/await. See the version check below.
Do not use `envelope_b64url` on this kind. A decline can omit the signed fields:

```json
{"elicitationId":"el_1","choiceId":"decline","clientFeatures":["config-plan"]}
```

Accepted answers use the existing `ok: true`, `alreadyAnswered: false` wrapper
with the settled `elicitation`; it adds `answeredChoiceId`, `answeredAtMs`,
`answeredDevice`, `answerSeq: 1`, `statement` and `signatureB64url` (if supplied).
Repeating exactly the same answer in the current round returns `alreadyAnswered: true`;
a different answer to a settled card conflicts unless its statement digest is
reused, which returns `statement_reused` first. A Cingulate accepted approval is **not** a
verified or applied plan: Callosum alone decides that.

When Callosum reports failed verification while time remains, the same card
reopens. Its old choice, answer time/device and signed bytes disappear; its
`answerSeq` remains 1 and its phone projection includes exactly:

```json
{"round":1,"unverified":{"code":"signature","reported_at_ms":10000}}
```

Possible codes are `time`, `plan`, `decision`, `signature`, `key`. Show **The
approval couldn't be verified. Nothing was changed.**, not “Declined”. Permit a
new signed answer within the remaining original lifetime. The next answer uses
`answerSeq: 2` and clears `unverified`.

If the same plan was filed again before the report, its new card is already open
and the answered one becomes `withdrawn` instead (0.76.0). The open card then
gets `unverified` without a `round`, and its first answer has `answerSeq: 1`. Show
the same sentence there.

Reopening bumps the pending revision and
pushes the card again. Withdrawal and expiry retract it; no timeout or missing
signature grants anything. Retained settled cards are readable for 24 hours.

The card record in `consent.list_pending`, `consent.watch_pending` changed items
and `consent.get` includes `round`, the JSON integer reopen count, with the same
value as that round's person notices. It is absent on the initial round, never
emitted as 0, and remains present after that round settles. A higher `round`
supersedes a final copy of the same elicitation id and shows as pending again.
Do not treat an id as permanently final across higher rounds. Requester
get/await records carry the same `round`; it is not renamed to `noticeRound`.

### Settings files, safety level and replaced settings (0.70.0)

An app that shows all three members below declares
`clientFeatures: ["config-plan", "config-plan-files"]` on list, get, watch and
answer. `config-plan-files` adds to `config-plan` and does nothing without it.
The service lists `config-plan-files/v1` in `capabilities.provides` when it can
serve them.

| `configPlan` member | Shape | Suggested wording |
|---|---|---|
| `files` | 1–64 rows `{module_id, operation, scope, scope_id, folder, file}`. `scope` is `project` or `workspace`; `file` is relative to `folder`. | `operation: "write"`: "Changes the settings file {file} in {folder}". `operation: "adopt"`: "Accepts the settings file {file} in {folder} as it is now". `operation: "removed"`: "Accepts that the settings file {file} in {folder} was deleted". |
| `safety_level` | `{old, new}`. The plan sets `new` for the whole computer: `open`, `balanced`, `careful` or `locked`. `old` is one of those, `custom` (the settings matched none of them) or null (unknown), and may equal `new`. | "Safety level: Balanced → Locked" (Open, Balanced, Careful, Locked; `custom` is Custom). With `old: null`: "Safety level: Locked". |
| `replaces_unreadable_settings` | `{module_id, message, path?}`. `message` says why that module's settings couldn't be read. | "The current settings couldn't be read. Approving replaces them completely." |

An app must show every row before it offers Approve. The exact caps are in the
[requester contract](consent-requester-v2.md#config-plan-requester-0210).
`folder`, `file`, `message` and `path` are one line of literal text each, without
control or invisible formatting characters.

An app that declares only `config-plan` gets the same card without the three
members. `other_sections.not_shown` names the ones left out, in the order
`files`, `safety_level`, `replaces_unreadable_settings`, beside anything the
requester put in `other_sections`:

```json
{"other_sections":{"not_shown":["files","safety_level"]}}
```

A nonempty `other_sections` already means Decline-only, so such an app offers
only Decline. This applies to list, get, watch and the card in answer replies.
Approvals also checks the answer itself: `approve` for a card that has any of
the three members needs `config-plan-files` in that call's own `clientFeatures`.
Without it the answer is refused with `elicitation_invalid_choice` before any
presence check, nothing is recorded and the card stays open. Decline needs only
`config-plan`. The signed statement is the same as for any other plan. See the
[handler-generated samples](../../test-vectors/config-plan-files-v1/README.md).

### What changes, in words (0.78.0)

When the requester sends them, a settings card has two members **beside**
`configPlan`, never inside it. The service lists `config-plan-texts/v1` in
`capabilities.provides` when it can serve them. They need no client feature: every
app that may read the card gets them in list, get and watch and in answer replies.

| Card member | Rows |
|---|---|
| `fieldTexts` | `{module_id, module_name, path, project_id?, title, from, to}`: the names of the module and the setting, and the old and the new value as the settings page writes them. |
| `fieldDirections` | `{module_id, path, project_id?, direction}`: whether the change loosens or tightens something, such as `loosens`. Treat a word that you don't know as `unknown`. |

```json
{"fieldTexts":[{"module_id":"example-tools","module_name":"Example Tools","path":"/wait","title":"Waiting time","from":"30 min","to":"2 h 15 min"}]}
```

- **Show** "Example Tools · Waiting time · 30 min → 2 h 15 min" instead of the id, the
  path and the raw values, which can move behind a detail view.
- **Each list has exactly one row for each row of `configPlan.changes`, in the same
  order.** Approvals refuses any other filing. If `module_id`, `path` or `project_id`
  of a row still differs from its change, don't use the list and show the plan.
- **Either list can be missing.** Then show that part from the plan, as before.
- `from` and `to` can be empty. Every text is one line of literal text, in which
  [hidden characters](consent-requester-v2.md#hidden-characters-in-card-text-0700) are
  replaced.
- **They are only for showing.** An app that signs a plan refuses one with a member
  that it doesn't know. It may ignore these two, because they stand beside the plan,
  and the plan still says everything that it allows. Never add them to a statement or
  a digest.
- **They can change while the card is open.** The same plan filed again with other
  words sends a `changed` item for the same `elicitationId`; draw the new words in
  place. A changed plan always comes as a new card.

See the [requester contract](consent-requester-v2.md#what-changes-in-words-0780) and
the [samples](../../test-vectors/config-plan-texts-v1/README.md).

### A change that projects take over

A change for the whole computer often has a second row for each project that has no
value of its own there. You may show such a pair once and name the projects beside it.
A row with a `project_id` only repeats another row in `changes` if all of this holds:

- That row has no `project_id`, and `module_id`, `path`, `old`, `new` and `apply` are the same.
- `old_source` and `new_source` of the project's row are neither `project` nor `workspace`.
- Its `fieldDirections` and `changedBy` say the same, where the card has them.

Otherwise show the row by itself. Sign and compare the plan with all its rows as always:
this is only about how the card looks.

### Who changed a setting, and what the two answers do (0.89.0)

The service lists `config-plan-authors/v1` in `capabilities.provides` when it can
serve these fields. They need no client feature. Look for them beside
`configPlan` in list, get and watch and in answer replies, not inside the plan.

- `changedBy` has rows `{module_id, path, project_id?, authors?, others?}`. Match
  a row to a change by those first three fields, not by its position. If a change
  has no row, say nothing about who made it. Never say “you” or “nobody”.
  Only rows of `configPlan.changes` can have one. Nobody is named for `files`, a
  safety level or the other parts of a plan, and a card with only `files` has no
  `changedBy`.
- Each author has `{agent_id?, by, worker?, description?}`. A Fonso is a named AI
  agent. Use the name the app knows for the id, or say “a Fonso” if it has no name
  for that id or the author comes without one. The service doesn't look up names.
- For `by: "command"`, say the file changed while a command of that Fonso ran.
  Don't say the Fonso changed it. Treat a `by` word you don't know the same way.
- Show a `description` as a quote from the Fonso, not as the app's account.
  `others: true` means somebody or something else changed the file, too. Without
  `authors` beside it, that is all that is known: “Somebody or something else
  changed it.”
- If `answerNote` is present, show the served `options[].label` texts and this
  sentence instead of the app's own words about what a no does. The option ids,
  effects and default don't change. Without the note, the labels are the usual
  ones and the app can explain the answers as before.

The first author rows and the first answer words stay with that card. Either
can arrive later in a `changed` item for the same `elicitationId` if it was
missing. None of these texts goes in a statement or digest. The history shows
the button that was pressed in `choice.label`.

See the [requester contract](consent-requester-v2.md#who-changed-a-setting-and-what-the-two-answers-do-0890)
and the [samples](../../test-vectors/config-plan-authors-v1/README.md).

### A code for what declining does

`config-plan-decline-does/v1` in `capabilities.provides` means the service can
serve `declineDoes` beside `configPlan`, wherever it serves `answerNote`. No
additional client feature is needed. The code can be present without a note, or
alongside one. An app that understands the code can tell what declining does
without comparing the note or labels:

- `leaves_the_file`: the file stays as it is and the new settings don't count.
- `restores_the_file`: the approved contents are put back in the file.

Say nothing based on a missing or unknown code. The note and labels keep their
usual meaning. A card with neither code nor note doesn't tell whether declining
changes a file: before 0.25.61 the CortexKit service sent no code for a file that it
puts back, and a program that asks before it writes has nothing to put back. Use
words that are true either way, such as "Don't use the new settings". A missing code may arrive in a `changed` item with the same
`elicitationId`; once present, it stays. It does not go in the statement, digest
or answer and does not change the available choices. See the
[requester contract](consent-requester-v2.md#a-code-for-what-declining-does).

### Local Alfonso Desktop config-plan answers (0.52.0)

When `capabilities.provides` lists `config-plan-local/v1`, the verified local
Alfonso Desktop can read and answer this computer's `config_plan` cards. The
daemon must stamp a direct, unscoped, non-federated operator route with
`operator_app: alfonso-desktop`; request parameters cannot give a caller this
authority. Older services refuse local Desktop answers for these cards. The
reader opt-in remains `clientFeatures: ["config-plan"]` for list/get/watch/answer;
`config-plan-local/v1` is a service capability, not a reader feature.

| Answer route | Top-level `v` in a supplied statement |
| --- | --- |
| Verified local Alfonso Desktop | `ck-config-consent-local/v1` |
| Paired phone or paired Desktop through Connected Devices (Callosum) | `ck-config-consent/v3` |

Approve requires `statement` and `signature_b64url` on both routes. Decline can
omit them on either route, but any supplied statement must match its route.
Approvals decodes the statement within the existing base64url and size bounds
and reads only `v` for this check. A mismatched or unreadable version (including
an unreadable supplied statement), or the wrong route at card admission,
refuses `elicitation_config_plan_required` without recording an answer. Callers
without an operator surface still receive `elicitation_operator_required`
before card lookup.

The local statement retains `computer`, `elicitation_id`, `round`,
`plan_digest`, `base_revision`, `decision` and `issued_at_ms` from v3, replacing
`device_fingerprint` and `pairing_id` with `local_key_fingerprint`.
Only Connected Devices interprets those claims and verifies the signature,
using the computer's registered local key for local answers.
In operator replies the accepted local answer carries `answeredSurface:
"operator_app"` without `answeredDevice`; paired answers carry `answeredDevice`
without `answeredSurface`. See the
[handler-generated samples](../../test-vectors/config-plan-local-v1/README.md).
