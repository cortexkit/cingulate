# permissions/v1 and the permissions page

Status: Cingulate aggregator implemented in 0.5.0; provider operations are specified
here but implemented by the grant-holding modules. Vectors:
[`test-vectors/permissions-v1/`](../../test-vectors/permissions-v1/README.md).
Consumers: Cerebellum (first provider), cingulate (aggregator), the phone and the
desktop app (the permissions page), Callosum (expose profiles).

The key words MUST, MUST NOT and MAY are normative. Field names are snake_case,
as in the brief that set these shapes; card references use cingulate's
elicitation ids.

## Why

Standing grants stay with the provider that enforces them (design ruling 12).
The operator still needs one page that lists every grant across modules and can
revoke any of them. `permissions/v1` is the provider side of that page; cingulate
fans out to the providers and serves the page.

## Provider capability

A module that holds standing grants declares `permissions/v1` in its manifest's
`capabilities.provides`. Callers find providers by capability, never by module
name. Cingulate itself does not provide `permissions/v1`.

### `permissions.list {agent_id?}`

Returns `{grants: [row, ...]}`, live grants only, filtered to one agent when
`agent_id` is given ([`provider-list`](../../test-vectors/permissions-v1/provider-list.json)).

```json
{"id": "grt_02", "agent_id": "agent-alf",
 "holder": {"kind": "agent", "agent_id": "agent-alf"},
 "module": "cerebellum", "subject_label": "Whole computer",
 "scope": "whole_computer",
 "scope_label": "the whole computer, including your mouse and keyboard",
 "group": "danger", "granted_at_ms": 1000000, "card_ref": "el_2"}
```

| Field | Meaning |
|---|---|
| `id` | Opaque, stable for the grant's life. |
| `agent_id?` | The local agent the grant belongs to; for a local worker grant, its supervising local agent (the head). Absent for operator, flow, project, module, installed_module, enrolled and federated grants. |
| `holder` | An open tagged object: `kind` is `agent`, `worker`, `operator`, `flow`, `project`, `module`, `installed_module`, `enrolled`, `federated`, or a future kind. See the kind-specific fields below. |
| `module` | The provider's module id, so the page can address a revoke. |
| `subject_label` | What the grant covers, for display: an app name, a site, "Whole computer". |
| `scope` | A token from the provider's declared vocabulary. Cerebellum declares exactly `app`, `whole_computer`, `site` and `all_sites`. Readers treat it as opaque: a reader that meets a token it doesn't know keeps the row, shows its `scope_label` and offers revoke, and never drops the row or fails the list for it, so a provider can add a grant kind without a reader release ([`provider-list-unknown-scope`](../../test-vectors/permissions-v1/provider-list-unknown-scope.json)). |
| `scope_label` | A human sentence for the grant. Surfaces show it as given and never compose wording from `scope`. |
| `group?` | `"danger"` for grants as broad as the danger option that minted them. Cerebellum sets it on `whole_computer` and `all_sites`, and only there. |
| `methods?` | A non-empty list of uppercase HTTP method names, such as `["GET"]`. A provider sends it only for grants it limits by method. Surfaces show it as given. |
| `expires_at_ms?` | Absent for a grant without expiry ("always"). |
| `ends_with_holder?` | `true` when the grant also ends as soon as its holder ends, for example a worker's grant that ends with that worker, whether or not it has `expires_at_ms`. Surfaces then show the lifetime from the holder, such as "Until this worker ends", instead of "Until revoked". For a holder of another kind they use neutral text such as "Ends by itself": a program run inside a Fonso's chat is listed under that Fonso, and it is the run that ends, not the Fonso. Absent means the grant lasts until revoked or until `expires_at_ms`. A reader that doesn't know the member shows the row as before and keeps it. |
| `granted_at_ms` | When the current form of the grant was minted. Always present: a reader drops a row without it, which would hide a grant the person can't then revoke. |
| `granted_at_bound?` | `"at_or_before"` when the provider doesn't know the real mint time, only that it is no later than `granted_at_ms` (for example, rows a store migration rewrote). Surfaces then show the time as an upper bound, such as "granted before 3 Nov". Absent means `granted_at_ms` is exact. A reader that doesn't know a value shows `granted_at_ms` as given and keeps the row ([`provider-list-grant-sources`](../../test-vectors/permissions-v1/provider-list-grant-sources.json)). |
| `source?` | Who decided the grant: `person` (a person answered a card or ask), `head_grant` (a head passed on, to its worker, a grant a person gave the head), `head_policy` (a head gave its worker access from its own default policy, with no person deciding), or `unknown` (the provider didn't record it, for example rows saved before it did). Absent means the provider doesn't report sources. The vocabulary is open: a reader treats a value it doesn't know as `unknown`. Surfaces may group or label rows by source, but MUST still list and offer revoke for every row, whatever its source ([`provider-list-grant-sources`](../../test-vectors/permissions-v1/provider-list-grant-sources.json)). |
| `card_ref?` | The id of the Cingulate card whose answer minted it: an `elicitation_id` (`el_…`) for a consent card, or an access ask id (`acc_…`) for a folder or permission ask. Absent when no card minted it, for example a grant from a worker's launch plan. Surfaces treat it as opaque. |
| `effect?` | `"deny"` for a [standing denial](#standing-denials). Absent for every grant. Providers emit it only after the readers-first step in that section. |
| `removal_note?` | One sentence for the person, 1–200 characters, that says what a removal changes beyond the permission itself: "From now on, your Fonsos see your messages and results without it." Shown as given in the question before the removal. Absent when there is nothing to add. (0.77.0) Approvals passes it on unchanged, and a reader that doesn't know it asks as before. |
| `words?` | The facts for showing the row in the person's language, with the same text forms as on cards. See [Words on a permission row](#words-on-a-permission-row). |
| `problem?` | `{"reason": "…", "text": "…"}` when the permission is in force, but something keeps it from working now, for example a module that is allowed in chats and gives a faulty description of itself. Surfaces show `text` as given below the row, as a warning, and keep offering the removal. `reason` is a code for tests with an open vocabulary: never build a sentence from it, and show nothing if `text` is missing. Two reasons are common to all modules. One is `catching_up`, on every shared permission that a module doesn't apply for now because it hasn't received all shared records again, for example after a restore from a backup. Its `text` is "Doesn't count yet: this computer is still catching up with your other computers." and then what the module does meanwhile: "Until then, you're asked." if it asks for each use, or "Until then, requests wait." if it holds them back. The other is `computer_removed`, when this computer has been removed from the account: "Doesn't count: it was given for a CortexKit account that this computer isn't in any more." It comes before `catching_up`. A denial goes on counting meanwhile and has no such member. (0.81.0) Approvals has always passed the member on unchanged, and a reader that doesn't know it shows the row as before. |
| `stopped_by?` | On a grant only: the `id` of a [denial](#a-denial-that-stops-a-grant-0770) in the same module's list that covers this grant completely, so that nothing is allowed through it now. Absent when nothing stops it, and also when a denial covers only a part of it. |
| `ends_with_row?` (0.94.0) | The `id` of the grant whose removal also ends this grant. Removing this grant on its own leaves that one. |
| `service?` (0.94.0) | An id such as `github`, of 1–64 lowercase ASCII letters, digits or hyphens, for a service without a plugin. |
| `plugin?` (0.94.0) | The plugin the permission is about. An object with `id` (the full Catalog name, like [a card's `target.id`](consent-requester-v2.md#the-service-a-card-is-about-0780): 1–214 visible ASCII characters without spaces) and optional `name` (1–64 Unicode scalar values without hidden characters). Other members are allowed. Not sent with `service`. |

**(0.51.0)** In the next Cingulate release, each `permissions.list_all` row's `module` equals its
enclosing `modules[].module`. Approvals enforces this, and a revoke addresses
that module using the row's id.

Row rules:

- **One row per subject per holder.** Upgrading "30 minutes" to "always" replaces
  the row in place: same `id`, no `expires_at_ms`, new `granted_at_ms` and
  `card_ref` ([`provider-list-after-upgrade`](../../test-vectors/permissions-v1/provider-list-after-upgrade.json)).
  Keeping the id means a revoke sent for the row the operator saw also ends the
  upgraded grant, the narrower outcome.
- **Expiry.** A grant drops out at `expires_at_ms`: a row is listed only while
  `now < expires_at_ms` ([`provider-list-after-expiry`](../../test-vectors/permissions-v1/provider-list-after-expiry.json)).
- **Holder lifetime.** A provider that sets `ends_with_holder` drops the row once
  the holder has ended (it is not listed after that), and a revoke of such a row
  before then works as for any row
  ([`provider-list-ends-with-holder`](../../test-vectors/permissions-v1/provider-list-ends-with-holder.json)).

**(0.71.0) Partial reads (`incomplete`).** A `permissions.list` reply may carry
`incomplete: true` beside `grants`:

```json
{"grants": [ ... ], "incomplete": true}
```

It means some of the module's permissions couldn't be read and are therefore
absent from `grants`, and **none of the missing permissions applies** until
they can be read. The rows in `grants` that were read are unchanged and apply
as before. Absent or `false` means complete. Any other value also counts as
incomplete (`true`); Approvals then logs one warning per module until a valid
value arrives, without logging the value itself. `incomplete` belongs on a
successful `permissions.list` reply, not on a failure.

### `permissions.record {id}` (0.78.0)

Returns the signed container of the shared record that a listed row belongs to, byte
for byte as the module holds it:

```json
{"container_b64url":"…","subject_names":{"connection:gmail-1":"Gmail"}}
```

- Only `reserved:cingulate` may call it. A provider serves it when it lists rows
  [that wait](#rows-that-wait-for-verify-its-you) or
  [shared denials](#shared-denials).
- `subject_names` is optional: the display names of the record's subjects by subject
  id, as in [a filing](consent-requester-v2.md#grant-cards-0450). They aren't signed and change nothing.
  Approvals ignores a name that isn't fit to show, one for a subject that isn't in
  the record, and one for a secret. Without a name, a sentence shows the id.
- An unknown id, and a row without a shared record, refuse `not_found`. So does a
  denial whose signed record hasn't come back yet.

### `permissions.revoke {id}`

Normally returns `{outcome: "revoked"}` or `{outcome: "not_found"}`. Unknown
and expired ids both answer `not_found`, never a module fault. A revoke that
ends work running under the grant answers `{outcome: "revoked", stopping: true}`;
the work's final state shows on the next read. Repeating a finished revoke
answers `not_found`.

**(0.94.0)** A `revoked` reply, with or without `stopping: true`, may carry
`ended`, an array of 1–100 distinct string ids of other rows that ended in the
same transaction, in the module's order. It MUST NOT include the id being
revoked or be sent with `not_found`, `save_unconfirmed`, or a refusal.

**(0.66.0)** A provider that declares `grant-revoke/v1` may answer
`{outcome: "save_unconfirmed", message: "<provider text>"}`. The grant no
longer authorizes anything new, but work it already allowed may still finish.
The provider keeps the row in `permissions.list` and withholds its
`grant_revoke_applied` confirmation until that work has ended. A repeated
revoke may answer `save_unconfirmed` again, and `not_found` once the work has
ended. The `message` must be a single line of 1–200 Unicode scalar values,
with no leading or trailing whitespace, control characters, U+2028, U+2029,
or bidirectional formatting characters (U+061C, U+200E–U+200F,
U+202A–U+202E, U+2066–U+2069).

**(0.71.0)** A `revoked` reply, with or without `stopping: true`, may also
carry `message` under those same text rules. It is the module's one sentence
for the person about what removing this permission also changed, for example
when removing it takes other permissions with it. A `not_found` reply ignores
`message`.

Vectors: [`provider-revoke-revoked`](../../test-vectors/permissions-v1/provider-revoke-revoked.json),
[`provider-revoke-stopping`](../../test-vectors/permissions-v1/provider-revoke-stopping.json),
[`provider-revoke-not-found`](../../test-vectors/permissions-v1/provider-revoke-not-found.json),
[`provider-revoke-expired`](../../test-vectors/permissions-v1/provider-revoke-expired.json).

### Provider admission

Revoking is operator authority. A provider admits `permissions.list` and
`permissions.revoke` only from `reserved:cingulate` and from the local operator's
`direct` route, and refuses every other caller with
`permissions_operator_required`
([`provider-revoke-refused-agent`](../../test-vectors/permissions-v1/provider-revoke-refused-agent.json)).
An agent's own narrower self-revoke operations, where a provider has them, are
separate operations and are not part of this capability.

### Worker grants

A grant answered for a worker is held by the worker's daemon-verified scope:
`holder: {kind: "worker", agent_id: <owning head>, scope_ref}`. `scope_ref` is
the scope reference from the daemon's route stamp; it is stable across the
worker's revival and new for each retry. The row is listed under the owning head's
`agent_id`. A worker grant is never keyed by any field the worker can set itself.

### Flow grants

A grant held by an installed flow version has no agent and no expiry, so it
carries neither the top-level `agent_id`, nor `holder.agent_id`, nor
`expires_at_ms`. Its holder is:

```json
{"kind": "flow", "flow_id": "flow_web_index", "flow_version": 3,
 "flow_install_id": "flowinst_9c41d2"}
```

| Holder field | Meaning |
|---|---|
| `flow_id` | Opaque string naming the flow. |
| `flow_version` | A positive integer of at most 2^53 − 1, the installed version of that flow. |
| `flow_install_id` | Opaque string naming that installation. |

The grant lasts while that installed flow version exists, so the row has no
expiry: retiring the installation, or installing a new version of the same flow,
ends it. A new version is a new holder, and the one-row-per-subject-per-holder
rule applies per version: rows for two versions of one flow are two rows, even
for the same subject. The row's `module` is still the provider that enforces the
grant and answers the revoke, which need not be the module that installed the
flow.

Flow rows appear only in an unfiltered `permissions.list`. They are not listed in
a `permissions.list {agent_id}` reply, even for a flow that an agent installed:
a caller filtering by agent asks for one agent's grants, and a flow row names no
agent.

### Project grants

A grant held by a project covers every agent and worker working in that project. It carries neither the top-level `agent_id` nor a `holder.agent_id`. Its holder is:

```json
{"kind": "project", "project_root": "/Users/example/Work/app"}
```

| Holder field | Meaning |
|---|---|
| `project_root` | The project's canonical root folder on the computer that holds the grant, an absolute path. |
| `label?` | A display name for the project, when the provider knows one. |

Surfaces show `holder.label` when present, and otherwise the last component of `project_root`, as "Everyone in <name>". Who answered the card that minted the grant is provenance only, in `card_ref`. Like flow rows, project rows appear only in an unfiltered `permissions.list` and `permissions.list_all`, never in a reply filtered by `agent_id`.

**A project's permission belongs to the project, not to its folder's path (0.94.0).** A person can
tell CortexKit that a project's folder has moved, and another project can take the old path later. So a
provider that keeps such permissions, or denials, for a project follows these rules:

- Store the project's id from Agents and Projects beside `project_root` when the person answers, and
  compare the id when you check a call. Read the call's project fresh for that. An id that begins
  with `pj-implicit1-` is made from the path of a folder that nobody registered. It proves nothing:
  treat such a row like one without an id, and store the project's own id once it has one.
- A row without an id counts only if exactly one project has the row's `project_root` as a folder or
  in `replacedRoots`, the list of its earlier folders, and the call comes from that project. Store that
  project's id then. If no project has the path in either place, the row counts for calls from that
  unregistered folder.
- After a move, list the row with the new folder in `holder.project_root`, under the same row `id`.
- A permission for a *folder or file* stays with the path that the card named, and so does an automation
  that watches a folder. They don't follow a project.

A signed permission or denial names a project only by its path. A provider that doesn't know a call's
project for certain gives no permission from such a row, and applies such a denial to every call.

### Module and enrolled grants

A grant can be held by a program rather than an agent, such as a vault
category grant that lets a module read the user's provider logins. Such a row
names no agent, so it carries neither the top-level `agent_id` nor
`holder.agent_id`. Its holder is one of:

```json
{"kind": "module", "module_id": "broca"}
{"kind": "enrolled", "name": "claustrum-auth-pi"}
```

| Holder field | Meaning |
|---|---|
| `module_id` | With `module`: the bare id of a supervised module whose identity the daemon verifies at launch (the attested principal `reserved:<module_id>`, written without the prefix). `kind: "module"` stays for CortexKit's own modules. |
| `name` | With `enrolled`: the name of a program the person approved by enrolment, such as a login plugin inside OpenCode or Pi (the principal `enrolled:<name>`, written without the prefix). The daemon does not supervise it, so its name is only what the person approved. |
| `label` | Optional, with either kind: a display name the provider writes, such as "Thalamus" or "Claude sign-in for Pi". Plain text, at most 80 characters. A surface shows it when present and otherwise shows the bare `module_id` or `name`; it never keeps its own table of names. |

Like flow rows, module and enrolled rows appear only in an unfiltered
`permissions.list`, never in a `permissions.list {agent_id}` reply. The row's
`module` is the provider that enforces the grant and answers the revoke. A
surface labels a `module` holder as a CortexKit module and an `enrolled` holder
as a program the person approved. A provider lists only grants a person can
safely revoke; keys a provider needs to run at all stay out of the list.

### Installed module grants (0.77.0)

(0.77.0) An `installed_module` holder is a module that the person installed,
which the service starts itself, and which isn't one of CortexKit's own modules.
`kind: "module"` stays for CortexKit's own modules; `installed_module` is never
the same kind and is never shown as a CortexKit module.

Its holder is:

```json
{"kind": "installed_module", "module_id": "key-guard", "label": "Key Guard"}
```

(`label` is optional; without it the holder is
`{"kind": "installed_module", "module_id": "key-guard"}`.)

| Holder field | Meaning |
|---|---|
| `module_id` | Required. 1 to 64 characters. The id of the installed module. |
| `label` | Optional. Plain text, at most 80 characters. The module's own claim about its name — nobody but the module itself vouches for it. |

Row and display rules:

- Like `module` and `enrolled` rows, an `installed_module` row names no agent: it
  carries neither top-level `agent_id` nor `holder.agent_id`. It appears only in
  an unfiltered `permissions.list` and `permissions.list_all`, never in a reply
  filtered by `agent_id` (nor in an agent-filtered `last_read`).
- The row's `module` is still the provider that enforces the grant and answers
  the revoke, which need not equal `holder.module_id`. `effect: "deny"` rows
  follow the ordinary [rules on any holder kind](#denials-on-any-holder-kind-0550).
- A surface always shows `module_id` beside any name and never calls the holder
  a CortexKit module:
  - When `label` is absent or equal to `module_id`, show the id once:
    `key-guard, a module you installed`.
  - Otherwise show the claimed name and the id together:
    `Key Guard (key-guard), a module you installed`.
- Cingulate passes `installed_module` holders through unchanged. It does not
  fill `holder.label` from the daemon catalog's `display_name` for this kind;
  that fill stays only for `kind: "module"`.

The [served samples](../../test-vectors/permissions-installed-module-v1/README.md)
show a provider list with one allowing row (no `label`) and one denial row (with
`label`), the page as served, and the removal of each row.

### Federated grants

A federated holder is a separate authority layer, never a local agent or module
grant. The provider authenticates only daemon-stamped `ScopeKind::Federated`
facts, refuses a present `parent_state` other than `linked`, and keys on the
pairing, peer class and selector:

`parent_state` describes the federated claim scope's link to its base scope.
`linked` means the parent is live at the named epoch and the daemon permitted
the link. Pending verification after a restart and ended links grant nothing.

```json
{"kind":"federated","peer_fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "pairing_id":"pairing-invented-1","peer_class":"computer",
 "selector":"exact_claim","claim":{"kind":"agent","agent_id":"Sage"},
 "label":"Juniper · Sage"}
```

`peer_fingerprint` is 32 lowercase hex characters. `pairing_id` is a non-secret
opaque token, new on every pairing. `peer_class` is the stamped `computer`,
`phone`, `sim` or `unknown`, not a harness-derived class. Every field must equal
the current stamp; reclassification never retains a previous class's authority.
Neither `reserved:callosum` without a federated stamp nor any local scope matches
a federated grant. On an unstamped Callosum route, harness `callosum-self` means
Callosum's own local calls; `fed-<class>:<fingerprint>` means a legacy forwarded
peer call, never Callosum's module authority. Existing phone operator and sim
inventory rules still apply to those legacy routes, not to stamped ones.

| `selector` | Matching rule |
|---|---|
| `exact_claim` | Requires a grantable `claim`, and matches only its canonical identity. |
| `claimless` | Forbids `claim`; matches only a stamp with no remote claim. |
| `all_claims` | Forbids `claim`; matches claimless and grantable claims for this pairing. Recorded only after an explicit choice; providers default to not offering it. |

Missing or unknown selectors match nothing. A `run` claim is never grantable and
is never covered by any selector, including `all_claims`. Remote claims have
these canonical identities (all fields are compared, including the kind):

- `agent`: `agent_id`.
- `worker`: `owner_module_id` and `worker_ref` (64 lowercase hex characters).
  `on_behalf_of` is display only, never authority inherited from that agent.
- `flow`: `flow_id`, `flow_version` (integer 1..2^53−1), `flow_install_id` and
  `flow_code_hash` (64 lowercase hex characters).

The remote ids are opaque printable non-space ASCII tokens, 1–256 bytes; worker
owners use the daemon's module-id grammar: 1–255 UTF-8 bytes, not `.` or `..`,
with no control characters, `/` or `\\`. The peer name, worker attribution,
`agent_name` and `flow_name` are display only. A federated row MUST omit both the
top-level `agent_id` and `holder.agent_id`; remote ids remain only inside
`claim`. These rows appear only
in an **unfiltered** `permissions.list`, never an agent-filtered list. Selector
and canonical claim identity are part of row identity and revoke: two different
selectors are distinct holders and a revoke targets only the opaque row id.

`holder.label` is plain text, at most 80 characters (truncate longer labels to
80 characters). Use the person's roster name first; never add “cloud” or
“hosted” unless those words are in that name. With roster name `Juniper`:

| Claim / selector | Label |
|---|---|
| agent `Sage` | `Juniper · Sage` |
| worker attributed to `Sage` | `Juniper · worker for Sage` |
| worker without attribution | `Juniper · worker` |
| flow `Morning-digest`, version 3 | `Juniper · automation Morning-digest v3` |
| claimless | `Juniper · any program` |
| explicitly chosen `all_claims` | `Juniper · everything on it` |
| run | No row, no standing-grant label. |

Since ck-cingulate 0.16.1, `claim` may also carry optional `agent_name` (agent or
worker) or `flow_name` (flow). A worker's name refers to `on_behalf_of`, not its
worker identity, and is rendered only when that id is present. Providers carry
names only from the daemon-stamped claim. Like module holders, federated holders
use the existing optional `holder.label` for display, not a second label field
or an app-maintained lookup table. The id remains beside the quoted name:

| Named claim | Label |
|---|---|
| agent `Sage`, name `Remote Sage` | `Juniper · “Remote Sage” (Sage)` |
| worker for `Sage`, agent name `Remote Sage` | `Juniper · worker for “Remote Sage” (Sage)` |
| flow `Morning-digest`, version 3, name `Daily digest` | `Juniper · automation “Daily digest” (Morning-digest) v3` |

Absent or invalid names preserve the unnamed labels above byte for byte. Names
follow the [card plain-text rule](consent-card-text-v1.md#federated-caller-names):
1–80 Unicode scalars, no control or bidi formatting characters. Invalid names
are omitted, never grounds for granting or refusing authority. The whole label
still has the existing 80-scalar truncation limit. `holder_label` rechecks names
before rendering. Cingulate relays provider labels unchanged, as it does a
provider-written module label; it does not resolve remote names from a local
roster. Missing labels fall back to the peer and canonical claim ids, not names
supplied separately by a requester.

Names never participate in selectors, canonical row identity, revocation keys
or grant matching. A different name or no name keeps the same grant; the same
name on a different id cannot match it. Display changes may change the listing
snapshot `version` but never its authority. The named reader sample is
[`federated-holders-named`](../../test-vectors/permissions-v1/federated-holders-named.json).

#### Liveness belongs to the grant-holding provider

Before applying a grant, listing it, or committing a consent answer into a grant,
the provider describes `fed-base:<peer_fingerprint>:<pairing_id>` through
`scope.describe`. Declaring `scope-federated/v1` admits that description even
after daemon restart and without having served the scope.

In a describe answer, `owner_synced` means the scope owner has supplied its
current scope inventory in this daemon incarnation. `owner_configured` means
that owner is configured to run on this daemon; false may mean maintenance,
not an ended pairing. An epoch identifies one lifetime of a scope reference.

| Description | Apply | List | Commit answer into grant |
|---|---|---|---|
| live | Admit subject to the provider's ceilings and severity rules | List | Commit |
| ended, or not live with `owner_synced: true` | Refuse | Delete grant | Refuse; no grant |
| not live with `owner_synced: false`, not live with `owner_configured: false`, or describe fails | Refuse | Fail the whole provider call, never a partial list | Refuse; no grant |
| any other answer | Refuse | Fail the whole provider call | Refuse; no grant |

A provider with no federated grants makes no liveness check. Cingulate turns a
failed provider call into `status: "unreachable"`, not an empty or partial list.
Revoke and apply MUST be serialized at the provider so revocation during a check
cannot admit work. A re-pair changes the base reference and never inherits old
grants. Verification loss and its return move the base to fresh epochs, closing
old routes without ending the base scope: grants remain
stored and unused while no call can arrive. When a provider first enables
`scope-federated/v1`, it converts old
`fed-computer:<fp>` grants to `claimless` for that pairing, never `all_claims`.

Handler-generated vectors: `federated-holders`,
`federated-holders-agent-filtered`, `federated-provider-liveness-unavailable`,
and `federated-revoke`. Cingulate only relays provider rows; declaring the scope
capability does not itself create a federated grant or row.

### Standing denials

A standing denial is a row that refuses a federated caller instead of admitting
it. It lets the person answer an ask with "don't allow, and don't ask again" and
see and undo that choice on the Permissions page next to their grants. Calls
that wait for an offline computer need this: they never wait for a card, so
without a lasting answer the same ask would come back on every call.

```json
{"id":"grt_09","effect":"deny",
 "holder":{"kind":"federated","peer_fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
   "pairing_id":"pairing-invented-1","peer_class":"computer",
   "selector":"exact_claim","claim":{"kind":"agent","agent_id":"Sage"},
   "label":"Juniper · Sage"},
 "module":"plexus","subject_label":"Mail","scope":"mail_read",
 "scope_label":"never read your mail","granted_at_ms":1000000,"card_ref":"el_9"}
```

Rows:

- **Federated holders only.** A provider sends `effect: "deny"` only on a
  `federated` holder. Denials for other holder kinds are not defined. (0.55.0) In
  the next release a denial may be on any holder kind; see
  [denials on any holder kind](#denials-on-any-holder-kind-0550).
- **Same row rules as a grant.** A denial has an opaque `id`, is listed while
  live, may carry `expires_at_ms`, and is revoked with `permissions.revoke {id}`.
  It never carries `group: "danger"`. The [liveness rules](#liveness-belongs-to-the-grant-holding-provider)
  apply unchanged, so a re-pair starts with no denials, just as it starts with
  no grants.
- **One row per subject per holder.** Turning an allow into a deny, or the
  reverse, removes the old row and mints a new `id`. A revoke is addressed to
  the row the person saw, and that row no longer describes the authority.
- **Revoking a denial** removes it. The subject then has no standing answer for
  that holder, so the provider asks again as its own contract says. It never
  turns into a grant.
- **Minted only by an explicit choice.** A provider records a denial only when
  the person picks a standing deny option on a card. A card that expires, times
  out, is withdrawn or is dismissed never mints a denial, even though its
  default answer is decline. The option's label says the answer is lasting, for
  example "Don't allow, and don't ask again".
- **`scope_label`** is the provider's sentence for the denial, such as "never
  read your mail". Surfaces show it as given.
- **Names** follow the federated rules above: display only, never part of the
  row's identity or matching.

Precedence. For one call, the provider takes its live rows for that pairing,
peer class and subject whose selector matches the call (see the selector table
above). Both grants and denials count:

1. A row is **specific** when its selector is `exact_claim` (for a call with a
   claim) or `claimless` (for a call without one). An `all_claims` row is
   **broad**.
2. If any specific row matches, decide from the specific rows only: refuse if
   one is a denial, otherwise admit.
3. Otherwise decide from the broad rows: refuse if one is a denial, otherwise
   admit.
4. If no row matches, there is no standing answer. The provider asks, or
   answers `consent_required`, as its own contract says.

So a denial beats a grant at the same or a broader selector, and an
`exact_claim` grant beats a broader denial. A `run` claim is never covered by
any row, grant or denial, so a run is never refused or admitted by a standing
answer. A call refused by a denial answers `consent_denied` and raises no card.

Readers first. A reader that predates this section would show a denial as a
grant, which tells the person the opposite of the truth. So:

- Phone and desktop Permissions pages MUST show a row with `effect: "deny"` as
  refused ("Not allowed"), never as access granted, and offer the same revoke.
- A row with an `effect` value a reader does not know MUST be kept and MUST NOT
  be shown as granting access.
- Absent `effect` means a grant, as before.
- No provider emits `effect` until the Cingulate aggregator, the phone app and
  the desktop app are confirmed tolerating it in their running builds. Cingulate
  relays `effect` unchanged, and it is part of the listing `version`.

Vectors: [`provider-list-federated-deny`](../../test-vectors/permissions-v1/provider-list-federated-deny.json)
(a provider listing with a grant and a denial) and
[`federated-precedence`](../../test-vectors/permissions-v1/federated-precedence.json)
(a decision table of rows, call and expected answer for providers to test against).

### Denials on any holder kind (0.55.0)

`effect: "deny"` may appear on a row of any holder kind, not only `federated`.
Service Connections already lists generic "Don't allow" rules (`plxr_…`,
scope `target_rule`) on a named action, on `*` or on a target scope, and email
rules with the effect "Don't allow" are planned. The standing-denial rules
above apply to every holder kind:

- A denial never carries `group: "danger"`.
- Revoking a denial removes it and never turns it into a grant.
- A reader keeps a row whose `effect` it does not know and never shows it as
  granting access.
- A row's effect is fixed under its `id`. Rows with opposite effects for the
  same scope may coexist under different ids (Service Connections' rule tables
  do this), but a guard never changes a row's effect in place.

Removing a denial can widen access: the holder asks again, or a broader allow
that the denial was overriding now applies. For example, with an email rule
"anyone may receive" and a "Don't allow example.test" rule, removing the
second lets mail to example.test go out under the first. So Approvals asks the
person to ["Verify it's you"](#removing-a-denial-needs-verify-its-you-0550)
before it removes one.

### A denial that stops a grant (0.77.0)

"Don't allow" always wins, also over a more exact "Always allow". A grant that a
denial covers completely stays listed, because it counts again when the denial is
removed. Its row then has `stopped_by` with the denial's `id`. When several do, the
provider names the most specific one.

- Show such a row as one that has no effect now, for example "Stopped by: …" with
  the denial's own `scope_label` and the way to its row. Both can be removed.
- **(0.78.0)** Approvals passes the member on when the row that it names is in the
  list that the same reader gets, and drops it otherwise. So an app can always lead
  to that row. In a list that was filtered with `agent_id`, or that is
  [incomplete](#incomplete-permissions-0710), the row can be missing although the
  denial counts. So a provider sends the member whenever a denial stops the grant,
  also without the denial's row.
- **(0.83.0)** Where Approvals drops the member, it puts a `problem` in its place unless
  the row has one: `{"reason":"stopped","text":"Has no effect now: a \"Don't allow\"
  stops it."}`. An app shows it like any other `problem`.
- A reader that doesn't know the member shows an ordinary
  grant, so a provider sends it when the apps have said that they read it.

### Holder kinds a reader does not know

`holder.kind` is open: a provider may later hold grants under a kind this
contract does not define. A reader that meets an unknown `holder.kind` MUST keep
the row, MUST NOT drop it and MUST NOT fail the list, and MUST NOT show it as
operator-held. Only `holder.kind: "operator"` is operator-held; a reader shows
an unknown kind as held by something other than the operator, from whatever
`holder` fields it can read, and never guesses at the missing ones.

Readers ship first: phone and desktop Permissions pages MUST tolerate unknown
kinds before any provider emits a `federated` row. Ignore unknown kind-specific
semantics, not the row itself; the keep-row rule above still applies. Cingulate
relays unknown holder kinds without changing or rejecting them.

### Email rule rows (0.51.0)

The Gmail holder (`plexus`) and Apple Mail holder (`cerebellum`) can add
`email_scope` to a standing email rule. Each row represents one rule for one
sending account on one computer. Mail drafts do not ask for approval. A send
card offers Send once; standing email rules are listed on the Permissions page.

A guard never changes a row's `email_scope` under the same `id`. Any change to
method, computer, account, `from` or recipients creates a new rule with a new
id and removes the old row. Thus `permissions.revoke {module, id}` removes
exactly the scope the reader showed for that id.

(0.53.0) A Gmail rule's connection is part of its identity. Rows with the same
computer, sender and recipients on different connections are separate grants,
each revoked using its own `id`. Changing the connection creates a new rule.

```json
{"email_scope":{"method":"gmail","computer":"0123456789abcdef0123456789abcdef",
                "connection_id":"connection-1",
                "account":{"address":"Sender@example.test","credential_id":"cred-1","account_id":"acct-1"},
                "from":["Sender@example.test","Alias@example.test"],
                "recipients":{"kind":"exact","value":"Reader@example.test"}}}
```

- `method` is `gmail` or `apple_mail`. `computer` is the sending computer's
  32-character lowercase hexadecimal Connected Devices machine id: the same id
  as `self.machine_id` in `callosum.computers_read`, the daemon's machine id,
  and grant `computers`. A list served by a computer normally names that
  computer, but Approvals does not enforce it, and a paired reader may be
  reading another computer's list. Readers name the computer from
  `callosum.computers_read` by id and show `Unknown computer ‹short id›`
  when it is not listed.
- (0.53.0) `connection_id` is required for Gmail and forbidden for Apple Mail.
  It is a string of 1–256 bytes with no control characters.
- `account.address` is required. Gmail also requires `credential_id` and
  `account_id`, and forbids `mail_account_id`; Apple Mail requires
  `mail_account_id` and forbids `credential_id` and `account_id`. Each id is a
  string of 1–256 bytes with no control characters.
- An address is 3–254 bytes with exactly one `@`, nonempty parts on each side,
  and no whitespace or control characters. Addresses are not normalized.
  `from` contains 1–64 distinct addresses of that account and includes the
  exact `account.address`.
- `recipients.kind` is `exact`, `domain`, or `anyone`. `value` is required for
  `exact` (one address) and `domain` (a lowercase ASCII domain), and forbidden
  for `anyone`. A domain is 1–253 bytes, with dot-separated labels of 1–63
  bytes of `[a-z0-9-]`; no label starts or ends with `-`.
- The `email_scope`, `account` and `recipients` objects are closed. A member
  that must be omitted cannot be sent as `null`.

#### Reply-only email rules (0.67.0)

A rule may instead use `recipients: {"kind":"replies"}` with either method.
The object is exactly that member and kind: `value` and every other member are
forbidden. Its `from` contains exactly one address, the address to which people
write. That address may differ from `account.address`, because mail can be
forwarded to an address that is not an address of the mail account. The usual
rule that `from` contains `account.address` therefore does not apply to this
kind. All other validation is unchanged, including Gmail's required
`connection_id`. Approvals treats a row's `scope`, including `email_reply`, as
provider text and passes it through unchanged.

Only a reply is covered by a `replies` rule; it never covers a new message or
any other send. Conversely, a rule whose recipients are `exact`, `domain` or
`anyone` never covers a reply. A denial with any recipients covers replies too
and always wins for them. Consequently a provider never emits a row with both
`effect: "deny"` and `recipients.kind: "replies"`. If one arrives, Approvals
drops the whole `email_scope` with its own warning cause, while keeping the row
and its denial effect.

The provider's `subject_label` and `scope_label` must each be true on their
own: some readers see only those labels, without `email_scope`.

## Cingulate aggregator

### `permissions.list_all {agent_id?, since_version?}`

Cingulate calls `permissions.list {agent_id?}` on every module that provides
`permissions/v1` and replies:

```json
{"version": "<hex>", "modules": [
  {"module": "cerebellum", "status": "ok", "grants": [ ... ]},
  {"module": "plexus", "status": "unreachable"}]}
```

- `modules` is sorted by module id, one entry per provider.
- `status` is `ok` (with `grants`), `unreachable` (the call failed, timed out or
  faulted) or `unsupported` (the module declares the capability but does not
  serve `permissions.list`). A module that could not be read is named by its
  status and carries no top-level `grants`; it is never returned as an empty live list.
- For a row whose holder kind is `module` and that carries no `holder.label`,
  Cingulate fills `holder.label` from that module's `display_name` in the
  daemon's `catalog.list`, when the module is registered and declares one. A
  label the provider wrote always wins. A surface therefore reads only
  `holder.label` and falls back to the bare `module_id`. (0.77.0) This fill
  applies only to `kind: "module"`; `installed_module` holders pass through
  without it.
- `version` is the lowercase hex SHA-256 of the RFC 8785 bytes of `modules`,
  after labels are filled, so a module renaming itself changes it. Clients
  treat it as opaque. When `since_version` equals the current version the
  reply is `{version, unchanged: true}` without `modules`.

Vectors: [`list-all-ok`](../../test-vectors/permissions-v1/list-all-ok.json),
[`list-all-unreachable`](../../test-vectors/permissions-v1/list-all-unreachable.json),
[`list-all-unsupported`](../../test-vectors/permissions-v1/list-all-unsupported.json),
[`list-all-unchanged`](../../test-vectors/permissions-v1/list-all-unchanged.json).

#### Related permissions (0.94.0)

Approvals declares `permissions-linked-rows/v1`. No client feature is needed:
apps that don't know `ends_with_row`, `service` or `plugin` can ignore them and
show each row as before. In both live and
`last_read` replies, Approvals checks links against the final `grants` in the same
module entry after filtering, including any kept rows that the reader gets.
The named id must be a string that appears exactly once, on a different row
with the same `holder` object. Both rows must be grants (no `effect` member),
and the named row must not itself carry a link. A link never crosses computers.
Approvals drops an unproven link, an invalid `service` or `plugin`, or both
`service` and `plugin` if both are present. It keeps the rows.

An older version passes on what the module sent, and the reply of a paired computer
doesn't say which version answered. So an app checks a link by the same rules itself
before it shows one row under another; then the version doesn't matter to it.

If an app gets no link, it MUST NOT infer anything about what else a removal
will end. A link applies only to the list the app got from this computer, even
when it offers a removal on all computers. See the
[samples](../../test-vectors/permissions-linked-rows-v1/README.md).

### Permissions last read (0.70.0)

Approvals declares `permissions-last-read/v1`. A reader that sends
`"clientFeatures": ["last-read-permissions"]` can get this additional member:

```json
{"module":"plexus","status":"unreachable",
 "last_read":{"read_at_ms":1797962400000,"grants":[ ... ]}}
```

- `last_read` is present only when Approvals has successfully read the full list
  since it started and can accept and keep a removal for the holder now. The
  holder must declare `grant-revoke/v1`, and the same catalog reply must neither
  prove the bus is absent nor trigger the incomplete-catalog refusal in
  [grant-revoke/v1](grant-revoke-v1.md#a-computer-without-the-message-bus-0700).
  A ready holder that fails to answer can be `unreachable`. An `unsupported`
  entry never carries the member.
- The entry still has no top-level `grants`. `last_read.grants` uses the live
  row shape, with the same labels, email-scope feature projection, named fleet
  computers and states, and `revoke_pending`. An empty array records a successful
  read with no rows to show; it is not a live answer from the holder.
- Rows at or past `expires_at_ms` are omitted, as are rows removed since the
  read: a direct `revoked` or `not_found` reply, or a confirmed stored removal.
  A list requested before the removal cannot put that row back in `last_read`.
  For a late confirmation, compare `applied_at_ms` with the start of the list request,
  not the arrival of its reply. A removal that predates the request doesn't hide a row
  in that list, nor does it hide a permission given again (`granted_at_ms` after `applied_at_ms`).
  A change by another path may not be known yet; removing an already-gone row
  is harmless, and the holder confirms `not_found`.
- With `agent_id`, only rows with that top-level `agent_id` are shown. Only an
  unfiltered successful read refreshes the remembered rows.
- `read_at_ms` is the computer's wall clock at that read; it doesn't advance
  during an outage. The snapshot lives only in memory. An Approvals restart
  or a complete catalog that no longer lists the module discards it.
- `version` covers the projected `last_read` member, but not its `read_at_ms`.
  Without the feature, the listing and its version keep the previous wire
  format byte for byte.
- (0.71.0) When the remembered read was incomplete, `last_read` may also carry
  `incomplete: true` for a reader with both features; see
  [Incomplete permissions (0.71.0)](#incomplete-permissions-0710).

See the [last-read vectors](../../test-vectors/permissions-last-read-v1/README.md).

### Incomplete permissions (0.71.0)

Approvals declares `permissions-incomplete/v1` in `capabilities.provides`.
This capability promises that Approvals marks partial provider lists, and
`last_read` snapshots taken from them, with `incomplete` for readers that
declare `incomplete-permissions`, and never adds `incomplete` to a listing for
a reader that does not.

A `permissions.list_all` request whose `clientFeatures` contains
`"incomplete-permissions"` gets `"incomplete": true` on a module's entry when
the provider's `permissions.list` reply carried `incomplete: true` (or a value
that counts as `true`, see above):

```json
{"module":"cerebellum","status":"ok","incomplete":true,"grants":[ ... ]}
```

- The entry still has `status: "ok"` and its readable `grants`. A complete read
  omits `incomplete`, and entries with `status` `unreachable` or `unsupported`
  never carry top-level `incomplete`.
- Without `incomplete-permissions`, `incomplete` is omitted and the reply keeps
  every byte, `version` included, of the reply served before this member. (0.76.0)
  [Kept rows](#shared-permissions-0450) are the one exception.
  With `incomplete-permissions`, `version` hashes the projected `modules`
  including `incomplete`.
- **With `last_read`.** Approvals remembers the latest successful read as
  today, complete or not. If that read was incomplete, `last_read` carries
  `"incomplete": true` beside `read_at_ms`, only for a request whose
  `clientFeatures` contain both `last-read-permissions` and
  `incomplete-permissions`:

  ```json
  {"module":"cerebellum","status":"unreachable",
   "last_read":{"read_at_ms":1797962400000,"incomplete":true,"grants":[ ... ]}}
  ```

  With `last-read-permissions` only, `last_read` has no `incomplete` even when
  the remembered read was incomplete. `version` covers `last_read.incomplete`
  and still excludes `read_at_ms`.
- The rows themselves, removals and the device check don't change. A row
  listed by an incomplete read is an ordinary listed row for revoke checks.

What to show (app authors):

- Say that some permissions of this module couldn't be read, and that they
  don't apply until they can be read. Choose wording that fits your surface;
  this contract does not prescribe exact words. When `last_read.incomplete` is
  `true`, the rows you are showing are also from a partial read and the module
  cannot be reached now.
- A row that is missing in an incomplete list is no proof that a removal
  worked; only the module's own outcome or a later complete list is.

See the [incomplete-permissions vectors](../../test-vectors/permissions-incomplete-v1/README.md).

### When modules are missing from the list (0.76.0)

While modules start, stop or update, the daemon can say that its own module list isn't
complete (`catalog_complete: false` in `catalog.list`). A module that isn't there yet
has no entry in `modules`, not even an `unreachable` one, so without a hint the page
would look as if its permissions didn't exist.

- `permissions.list_all` then asks the daemon again for up to three seconds and answers
  as soon as the list is complete.
- If it still isn't, the reply has what is there, and `"catalog_incomplete": true` at
  the top level for a request whose `clientFeatures` contains
  `"permissions-catalog-state"`:

  ```json
  {"version":"<hex>","catalog_incomplete":true,"modules":[ ... ]}
  ```

- The member is only ever `true`. It is missing when the list is complete and when an
  older daemon doesn't say. `version` doesn't cover it, so an `unchanged` reply carries
  it too.
- Approvals remembers nothing about the missing modules from such a reply: their
  [last-read permissions](#permissions-last-read-0700) stay as they were.
- `permissions.revoke` doesn't wait. What it does with an incomplete list is in
  [grant-revoke/v1](grant-revoke-v1.md#a-computer-without-the-message-bus-0700).

What to show (app authors): say that some modules are still starting and that their
permissions are missing here. Never show an empty list as "no permissions" while the
member is there. Read again after a few seconds.

See the [samples](../../test-vectors/permissions-catalog-state-v1/README.md).

### Went-back permissions (0.88.0)

Somebody can put the whole CortexKit folder back to an older day, for example with
Time Machine. All its databases go back together, so permissions that were taken away
since then count again. Approvals notices this at its next start and keeps a notice
until an app says that the person has seen it. Approvals declares
`permissions-went-back/v1` in `capabilities.provides`.

A `permissions.list_all` request whose `clientFeatures` contains
`"permissions-went-back"` gets `went_back` beside `modules` while there's a notice:

```json
{"version":"<hex>","modules":[ ... ],"went_back":{"to_ms":1797796800000,"noticed_at_ms":1798304400000}}
```

- `to_ms` is the time that the permissions are from. `noticed_at_ms` is when Approvals
  noticed it, and names this one notice. If the folder goes back again before anybody
  looked, `to_ms` stays the older day and `noticed_at_ms` is new.
- `version` covers `went_back`: it's then the SHA-256 of the RFC 8785 bytes of
  `{"modules":…,"went_back":…}`. So a reader that polls with `since_version` gets a new
  reply when the notice comes or goes. There's no other notification.
- Without the feature, the reply and its `version` stay as they were, byte for byte.

**Show** one line on the page: "Your permissions are from Sunday, 21:00. What you took
away since then may count again.", with the day and time in the person's own time zone,
and with the date from seven days on. On a page about another computer, name that
computer instead. A button on the line opens what counts now, newest first by
`granted_at_ms`, and then sends:

```json
{"method":"permissions.went_back_seen","params":{"noticed_at_ms":1798304400000}}
```

- The reply is `{}`, and the notice is gone for every app of the person. The number of
  another notice changes nothing and gets `{}` too, so a page that is out of date can't
  end a newer notice.
- It changes no permission, so nobody is asked to verify it's them, and the history
  doesn't mention it.
- Only the person's apps may send it: the desktop app on this computer, a paired phone,
  and the desktop app of a paired computer. Everybody else gets
  `permissions_operator_required`, also a plain local program and a simulator, which may
  read the list.
- `params` holds exactly `noticed_at_ms`, a nonnegative integer. Anything else is
  refused with `elicitation_invalid_request`.

What Approvals can't notice: a program that copies everything on the computer back,
and the folder of a single service put back alone.

See the [went-back samples](../../test-vectors/permissions-went-back-v1/README.md).

### Serving email rule scope (0.51.0)

`permissions.list_all` accepts optional `clientFeatures`, an array of strings.
Like consent reads, it refuses invalid declarations with
`elicitation_invalid_request` and logs the reason `client_features_invalid`.
`clientFeatures` is not forwarded to providers.

Cingulate validates `email_scope` when it reads holder rows. Like malformed
`fleet` metadata, malformed email scope is discarded in full, leaving the row
and its revoke action intact. Cingulate logs once per provider module and
validation cause, without logging address or account values. Valid scope is
served unchanged only to a reader that declares `email-scope`; other readers
get the same row without the member. `version` hashes the projected `modules`,
so `since_version` uses the inventory visible to the requesting reader.

(0.67.0) A scope with `recipients.kind: "replies"` is served only when the
reader declares both `email-scope` and `email-scope-replies` in
`clientFeatures`. Every other reader gets that row without `email_scope`.
Other recipient kinds do not require the second feature. The projection still
happens before hashing, so each reader's `version` describes the rows it is
served.

`permissions.revoke` is unchanged. Revoking a rule uses its existing module
and row id, without passing email scope or affecting a different account's row.
See the [served email-scope vectors](../../test-vectors/permissions-email-scope-v1/README.md).

### `permissions.revoke {module, id}`

Both members are those of the row in `permissions.list_all`. `module` is the module's id;
there is no `module_id` here.

Cingulate forwards `permissions.revoke {id}` to `module` and replies with
`outcome`:

| outcome | When |
|---|---|
| `revoked` | The provider answered `revoked`. (0.71.0) May carry `message`, see below. |
| `stopping` | The provider answered `revoked` with `stopping: true`. The revoke is ending running work; the final state shows on the next read. (0.71.0) May also carry `message`. |
| `already_gone` | The provider answered `not_found`. |
| `module_unreachable` | The provider could not be reached or faulted. |
| `pending` | The provider declares `grant-revoke/v1`; the revoke is stored and will reach it. See grant-revoke/v1. (0.66.0) A provider reply of `save_unconfirmed` also answers `pending`, with an optional `message`. |
| `refused` with `code` | (0.78.0) `lift_required` for a [shared denial](#shared-denials). `not_a_provider` when `module` does not provide `permissions/v1`; otherwise the provider's error code, if the revoke isn't stored for it. |

(0.70.0) If a complete catalog proves that no `ckbus` is installed, a durable holder uses the
direct path without an outbox: `pending` is limited to a valid `save_unconfirmed`, while an
unready holder or a failed or lost direct call answers `module_unreachable`. See
[grant-revoke/v1](grant-revoke-v1.md#a-computer-without-the-message-bus-0700).

For providers that declare `grant-revoke/v1`, the revoke is also durable and may answer `pending`; see [grant-revoke/v1](grant-revoke-v1.md).

**(0.66.0)** When a durable provider answers `save_unconfirmed`, the reply
carries its `message` unchanged if it meets the provider text rules above.
An invalid or missing message leaves plain `pending`. A reader shows the
message as given and adds no words that say the removal is complete. A reader
that ignores `message` shows its usual pending text. Approvals marks the
listed row with `revoke_pending: {requested_at_ms}` while the removal is
unconfirmed. See the [served samples](../../test-vectors/permissions-save-unconfirmed-v1/README.md).

**(0.71.0)** When a provider answers `revoked` with a `message` that meets the
provider text rules above, Approvals passes it on unchanged beside `revoked`,
or beside `stopping` when the provider also sent `stopping: true`. The single
`{module, id}` reply is `{"outcome":"revoked","message":"…"}`, and in `targets`
the field appears on that target's result object. An invalid `message` is
dropped with a warning and the outcome stays `revoked` (or `stopping`). With
`not_found` the provider's `message` is ignored, so `already_gone` never
carries one. No client feature is needed: apps ignore a member they don't
know. A reader shows `message` as the module's own sentence about what this
removal also changed, as given.

**(0.94.0)** Approvals passes `ended` beside `outcome: "revoked"` or
`outcome: "stopping"` when it read the pressed row live while preparing the
removal. It keeps only ids in that same read, in the order the module sent them,
and omits the member if none remain. An id is not excluded just because it is
also another target in the same call. An invalid list is dropped as a whole with
a warning and the outcome is unchanged. For `targets`, `ended` belongs to the
individual target's result. It never appears beside `pending`, for
`scope: "all_computers"`, or on any other outcome. If `ended` is missing, the
reply makes no claim about other rows; the app reads the list again.
`ended` does not remove extra rows from a `last_read` snapshot; the next live read
shows the module's current list.

**(0.89.0)** <a id="a-modules-own-reasons-0890"></a>A module can say why in a form that apps can
put into the person's language: a list `causes`, as in [Why something failed](consent-phone-v2.md#why-something-failed).
Approvals passes it on in these places:

| The module sends `causes` | The app gets them |
|---|---|
| in the `detail` of a refusal of `permissions.revoke` | beside `refused`, or beside `pending` when the revoke is stored for the module |
| in its reply `revoked` or `save_unconfirmed` | beside `revoked`, `stopping` or `pending`; in `targets`, on that target's result |
| in the `detail` of a refusal of `permissions.list` | on the module's entry in `modules`, beside `status` |

Approvals writes the module's id into an entry without `module`, and leaves out an entry that breaks the
rules of the shared list. Everything else stays as the module sent it. A refusal can be an Error frame or
an ordinary reply `{"error": {"code", "message", "detail": {"causes": […]}}}`. An app looks up the words of an entry
under its `module`. It can show them instead of `message`, which stays English. With `already_gone` there are
none. No client feature is needed. See `module-removals.json` and `module-list-unread.json` in the
[samples](../../test-vectors/causes-cingulate-v1/README.md).

`module_unreachable` covers both a provider that never received the revoke and
one whose reply was lost, so the grant may or may not be revoked until the list
is reloaded. A provider Error frame maps to `refused` with its code unchanged. (0.89.0) So does an
ordinary reply `{"error": {"code", "message", "detail"?}}`, which counted as unreadable before;
transport failures, lost replies and unreadable replies map to `module_unreachable`.
When the revoke is stored for a provider with `grant-revoke/v1`, all of these map to
`pending`, since 0.76.0 also an Error frame: the provider still gets the stored revoke.

**Read `outcome` before `code`.** A provider's code beside `refused` can be spelled like one of
Approvals' own errors. The error `permissions_unavailable` for the whole call says that nothing was
removed. The *result* `{"outcome":"refused","code":"permissions_unavailable"}` doesn't: only the
provider could say so. Tell the person that the removal isn't confirmed, and read the list again.
These codes beside `refused` do mean that nothing was removed, and a provider MUST NOT use them in a
refusal of `permissions.revoke` for anything else: `not_a_provider`, `grant_id_required`, `row_changed`,
`scope_unsupported`, `lift_required` and `operator_confirmation_declined`.

Vectors: [`revoke-revoked`](../../test-vectors/permissions-v1/revoke-revoked.json),
[`revoke-stopping`](../../test-vectors/permissions-v1/revoke-stopping.json),
[`revoke-already-gone`](../../test-vectors/permissions-v1/revoke-already-gone.json),
[`revoke-module-unreachable`](../../test-vectors/permissions-v1/revoke-module-unreachable.json),
[`revoke-refused-not-provider`](../../test-vectors/permissions-v1/revoke-refused-not-provider.json).

### Authority

The request carries no authority field and there is nothing to mint. Admission
uses the route stamp, like `consent.answer`:

- `permissions.revoke` is admitted from `reserved:callosum` on a paired phone or
  Alfonso Desktop operator route and from the local operator's `direct` route
  ([`revoke-direct`](../../test-vectors/permissions-v1/revoke-direct.json)).
- `permissions.list_all` is admitted from `reserved:callosum` on those same
  operator routes or a simulator route, and from `direct`.
  The list is the operator's whole grant inventory, so a paired Mac relaying
  through Callosum, which carries no operator-surface stamp, can't read it
  ([`list-all-refused-no-operator-surface`](../../test-vectors/permissions-v1/list-all-refused-no-operator-surface.json)).
- Everything else is refused with `permissions_operator_required`, including
  `reserved:callosum` without the operator-surface stamp and every agent route
  ([`revoke-refused-not-operator`](../../test-vectors/permissions-v1/revoke-refused-not-operator.json),
  [`revoke-refused-no-operator-surface`](../../test-vectors/permissions-v1/revoke-refused-no-operator-surface.json),
  [`list-all-refused`](../../test-vectors/permissions-v1/list-all-refused.json)).

**(0.45.0)** Starting with Cingulate 0.45.0, the call asks the person
once before queueing a revoke or calling the provider. The daemon confirms
silently from the trusted desktop and the paired phone, and prompts other
direct callers to "Verify it's you" (Touch ID or a password).
Without confirmation, the call answers
`{"outcome":"refused","code":"operator_confirmation_declined"}` and does not
revoke anything (see [`served-revoke-confirmation-declined`](../../test-vectors/permissions-v1/served-revoke-confirmation-declined.json)).

The daemon's Callosum harness prefixes are `fed-phone:` for the phone,
`fed-app:` for paired Alfonso Desktop, and `fed-sim:` for a simulator. Under a
federated scope, the stamped peer class takes the place of the harness prefix.
Cingulate derives simulator admission separately from consent's operator-surface
flag. Neither `fed-computer:`
(spelled `fed-mac:` by Callosum builds before the rename) nor `fed-unknown:`
admits either permissions operation; the prefixes grant nothing
under a principal other than `reserved:callosum`.

<a id="removing-a-denial-needs-the-device-check-0550"></a>

### Removing a denial needs "Verify it's you" (0.55.0)

Before it confirms, `permissions.revoke` reads the holder's current rows: for
`{module, id}` that module's rows, and for `targets` the rows of each target's
module. Each pass reads up to four modules at once, then checks the targets in
request order. The removals themselves run one by one. (0.70.0) If a holder cannot be read, a
[last-read row](#permissions-last-read-0700) can stand in for the live row.
The target row decides the confirmation:

| Target row | Confirmation |
|---|---|
| No `effect` (an allow) | Unchanged: the declared `permissions.revoke` confirmation, silent from the trusted Desktop and the paired phone. |
| `effect: "deny"`, any other `effect` value, or no live or remembered row for the target | "Verify it's you". |

"Verify it's you" is `operator.confirm` with `kind: "operation"` and
`operation: "permissions.unblock"`. Approvals does not list that operation in
its manifest's `confirm_operations`, so the daemon never confirms it without
asking the person, whatever the trusted-route shortcut would allow:

- This computer's routes, the local Alfonso Desktop included, get "Verify it's
  you" as the local prompt (Touch ID or the password). From a plain terminal
  the daemon refuses before any prompt when it refuses dangerous terminal
  requests.
- A route counts as a device route when its principal is `reserved:callosum`
  and its harness is `fed-phone:<fingerprint>` from a production phone build,
  or `fed-app:<fingerprint>` from any Alfonso Desktop build. The daemon sends
  "Verify it's you" to that device: Face ID, Touch ID or the passcode on the
  phone, or Touch ID or Windows Hello on the paired Desktop, through Connected
  Devices.
- A development phone build's `fed-phone:` route is not a device route, so it
  gets no way to "Verify it's you" for this removal. Remove a denial from a
  production phone build, a Desktop or this computer.

The summary names the module's display name (its id when it has none) and the
row, so the check is bound to that one removal:

| Row | Summary |
|---|---|
| Denial | `Remove the "Don't allow" rule "<scope_label>" for <holder.label> in <module>` |
| Unknown effect | `Remove the rule "<scope_label>" for <holder.label> in <module>` |
| Holder listing not read | `Revoke a permission Approvals couldn't read in <module>` |
| Id missing from a readable holder listing (0.67.0) | `Revoke a permission that <module> no longer lists` |

`subject_label` stands in when `scope_label` is missing, and ` for
<holder.label>` is left out when the holder has no label. (0.77.0) For an
`installed_module` holder, the holder part is `label (module_id)`, or
`module_id` alone when `label` is absent or equal to `module_id`, so the check
always names the module's id beside any name the module claims for itself.
Control, format and
separator characters in provider text become spaces. With several `targets`,
one check covers the batch when any target needs it, and the summary is
`Revoke <n> permission(s) on this computer|all computers, including <rows>`,
naming each target that needs the check, separated by `; `. A summary never
passes the daemon's limit of 200 characters: a single row's label is
shortened with `…`; in a batch, every label is shortened evenly, and when
labels of about 12 characters still don't fit, the summary counts those rows
and names their modules instead: `Revoke <n> permission(s) on <scope>,
including <k> "Don't allow" rule(s) in <modules>` when every counted row is a
denial, and `Revoke <n> permission(s) on <scope>, including <k> permissions
that need "Verify it's you" in <modules>` otherwise (`permission that needs`
when <k> is 1), with modules joined by ` and `. Summaries are for the person;
readers never parse them.

A declined check and a failed one both answer
`{"outcome":"refused","code":"operator_confirmation_declined"}`, and nothing
is called, published or queued. Apps therefore say "Not removed. Verifying
it’s you didn’t complete.", not "You declined.". Both apps use the same
pattern, "<what didn’t happen>. Verifying it’s you didn’t complete.", for a
failed or cancelled "Verify it's you".

A failed read no longer refuses `module_unreachable` before the check.
Approvals asks for "Verify it's you" first and then proceeds as before: a
`{module, id}` revoke to a holder that declares `grant-revoke/v1` is queued and
answers `pending`, and a `targets` revoke reads again after the check and
answers `module_unreachable` if that read fails. A holder that is neither ready
nor declares `grant-revoke/v1` still answers `module_unreachable` at once,
because no revoke could reach it.

The durable revoke event and a removal on all computers are sent only after the
check, and the event says so with `check: "device"`
([grant-revoke/v1](grant-revoke-v1.md#verify-its-you-for-denials-0550)).

Approvals waits up to 290 seconds for the person, so allow about 300 seconds
for the reply. A guard that offers its own revoke (for example Service
Connections' Rules dialog on the Desktop) asks for the same "Verify it's you" for a
denial before it changes anything, and uses the same confirmation deadline (up
to about 290 seconds), not a short call deadline. A revoke that comes from
Approvals (the `reserved:cingulate` route, or a revoke event that carries
`check: "device"`) was already checked, so the guard doesn't ask again and the
person sees one prompt.

Readers:

- Apps show a denial as "Not allowed". Where they offer Remove, they show the
  "Verify it's you" hint for a denial or an unknown effect. An app may keep Remove
  unavailable for rows it can't read.
- For an allow, an app shows no such hint on the trusted Desktop or the paired phone,
  whether the row is removed on one computer or on all: nobody is asked there. The
  exception is a person who has set routine actions to "Always ask", as the safety level
  Locked does. The daemon then asks by itself. A paired Desktop that removes a row of
  another computer is always asked.
- Apps clear their own pending state from a fresh read of the row, never from
  a version change, and read once without `since_version` after a revoke
  reply. The listing `version` hashes the listing's content, so after a guard
  keeps a denial it differs from the inventory that showed `revoke_pending`
  but can equal the inventory from before the request.

Samples: [`permissions-deny-revoke-v1`](../../test-vectors/permissions-deny-revoke-v1/README.md).

### Aggregator refusals

| code | Meaning |
|---|---|
| `permissions_operator_required` | The route lacks the authority required for this operation. |
| `permissions_unavailable` | The daemon's `catalog.list` failed or timed out; the complete provider inventory is unknown. This whole-request refusal is retryable, never an empty inventory. On revoke no provider request was sent, so retrying is safe, unlike `module_unreachable`. |

### Words on a permission row

Providing `words` does not require a separate client feature. A module can give
`words` for `subject_label`, `scope_label`,
`removal_note`, `line` and `problem` (the `text`, not the `reason`). Include exactly
the texts on the row. A Fonso value carries its id and, when known, its name.
Show the whole row in the person's language only if all its words are usable;
otherwise show the whole English row. Other rows are unaffected. Words are only
for display, never for a signature, a row's identity, or a removal decision.

Approvals passes the words through in both live and `last_read` rows. It removes
the module's `line` and `words.line`; when it reads a matching signed denial, it
writes its own `line` and replaces `words.line` with the
[signed denial's translation phrase](deny-payload-v1.md#words-for-translation),
whose module is `cingulate-grant`.
If that line has no phrase, it leaves the whole row in English. When Approvals
adds a `problem` for an unlisted denial or writes its own `removal_note` for
unreadable fleet data, it adds the corresponding phrase only to a row with `words`.

A provider sends at most 1 KiB of `words` for a row and drops `words` from every
row when its list would exceed 1 MiB. If the `permissions.list_all` reply would
exceed 3 MiB, Approvals drops `words` from every row, not the rows themselves or
another member. `version` covers the list as served, excluding read times.

### `permissions.report_removed` (0.90.0)

When a person's switch or button ends permissions that your module keeps, report
the press to Approvals. Call only if Approvals advertises `history-removals/v1`.
Use the module's own route, without a Fonso's session or a relayed device. Do not
report automatic removals, answers on approval cards, or removals Approvals
already asked for through `permissions.revoke`.

```json
{
  "id": "press-42",
  "removed_at_ms": 1798355417912,
  "scope": "all_computers",
  "pressed": "plugin_off",
  "by": {"place": "this_computer"},
  "rows": [{
    "id": "mail-access",
    "holder": {"kind": "agent", "agent_id": "agent-cedar"},
    "scope_label": "Cedar may use Mail"
  }]
}
```

- `id` is your id for the press, 1–64 ASCII letters, digits, underscores or
  hyphens. `removed_at_ms` is the time of the press, in Unix milliseconds. A future
  time counts as now. Use `scope: "all_computers"` if at least one of the removed
  permissions was also signed for other computers; otherwise use `"this_computer"`.
- `pressed` is a word of 1–32 characters. Known words are `plugin_off`,
  `server_removed`, `server_change_accepted`, `ability_off`, `ability_reduced`,
  `ability_changed` (0.95.0: a swap, or several abilities changed in one save),
  `plugin_only_read` (0.104.0: the person lets a Fonso only read with a plugin that it could
  also change things with), and `command_line`. An unknown word adds no line to the history.
- Omit `by` or send only what you know. `place` can be `this_computer`,
  `paired_computer` or `phone`; an unknown word is ignored. `device` is the paired
  device's fingerprint from the route (32 lowercase hex digits). Send
  `verified: true` only if this press passed “Verify it's you”. Don't guess.
  With `pressed: "command_line"` and neither `verified` nor `device`, the history
  says that a command did it and names no person (0.96.0): anybody could have run it.
- Send 1–64 `rows` as they stood in your list before the press. Each needs its
  `id`, `scope_label` and `holder`. Use `effect: "deny"` for a removed “Don't allow”;
  leave it out for a permission. Other row members can be present. If a permission
  wasn't listed, use the same form with a stable id and the words your page shows.
  Long labels aren't refused: the history cuts what doesn't fit. Only the whole
  call has a limit, 1,310,720 bytes.
  Rows with the same holder, effect, subject label and scope label are shown once, even
  if their ids differ. If some permissions aren't in `rows`, give their count in `more`,
  a positive integer.
- **Write each `scope_label` so that it says by itself what it's about,** as in "Can use
  Notes.": the line that the history shows for the whole press has no other text of the
  row. It may differ from the text in your list, where the subject label stands right above it.
  If several rows have the same `scope_label` and different subject labels, the
  history puts the subject label before each one, and the entry stays in English (0.99.0).

A reported row can include the same `words` as a listed row. Only the words of
texts shown in the history are retained. Unusable words do not refuse the report.

The reply is `{"recorded": true}`. Invalid parameters are refused with
`invalid_params`; a call from another route is refused. Save the report in the
same transaction as the removal. If the call has no answer or fails with
`elicitation_store_error`, retry with the same id. The first report from your
module with that id stands for as long as Approvals keeps it; later reports get
the same reply and add nothing. Keep at most 200 presses for 30 days while
Approvals is unavailable, and discard them on seeing an Approvals without the
capability. See the [samples](../../test-vectors/history-removals-v1/README.md).

### `permissions.report_given` (0.95.0)

When a person gives permission or sets a “Don't allow” on a module's page, the
module can report it to Approvals. Call only if Approvals advertises
`history-given/v1`. Use the same route, outbox, retry rules, refusals and limits
as for `permissions.report_removed`. An id is independent of the id in a removal
report, so both calls can use the same id for the same press.

```json
{
  "id": "press-43",
  "given_at_ms": 1798355417912,
  "scope": "this_computer",
  "pressed": "plugin_on",
  "by": {"place": "this_computer"},
  "rows": [{
    "id": "mail-access",
    "holder": {"kind": "agent", "agent_id": "agent-cedar"},
    "scope_label": "Cedar may use Mail"
  }]
}
```

- `given_at_ms` is the time of the press, in Unix milliseconds. A future time
  counts as now. Use `scope: "all_computers"` if any row also counts on other
  computers, otherwise `"this_computer"`.
- Send 1–64 `rows` as they stand in your list **after** the press, with their
  `words` when available. Either all have `effect: "deny"`, or none have `effect`.
  A mixture is refused with `invalid_params`, field `rows`: if a press sets both, send
  two reports with ids of their own. `more` and `by` work
  as they do for removals. When a report has both `by.place` and `by.device`, the
  history shows the device, not the place.
- Known `pressed` words are `plugin_on`, `server_added`, `rule_added`,
  `ability_on`, `ability_widened`, `ability_changed` (a swap, or several abilities
  changed in one save), `plugin_read_and_write` (0.104.0: a Fonso that could only read with a
  plugin may change things, too), and `command_line`. An unknown word adds no line.

One press creates at most one report of each kind. Send `report_given` for
every permission or “Don't allow” that is new or allows more than before. Send
`report_removed` for what the person took away that no given row already says.
When a “Don't allow” becomes a permission, or three choices become five, don't
report the old row as removed. If one calendar was swapped for another, report both
with `pressed: "ability_changed"`: one was given and one was removed. If one save widens the
calendar and narrows reminders, report the calendar as given and the reminders
as removed. Report changes made in the terminal too if your module already
reports removals made there. With an Approvals without `history-given/v1`, keep
reporting removals as before.

Don't report an answer to a card or a permission already reported by
`fleet.record_publish`. Don't report defaults, imports or updates that nobody
pressed a button for. Don't report a press that changes nothing because the
permission or rule is already there. See the
[samples](../../test-vectors/history-given-v1/README.md).

Approvals stores the texts of both reports until the person deletes the history. So
don't name the people whose chats or email a permission lets somebody read, neither when
it's given nor when it's removed. Give a number instead, such as "3 chats" or "1 email
address", or say "All chats". A rule for sending email to one address keeps that address,
as the answer to an email card does.

(0.96.0) For something that a person ticks for an ability, such as a calendar, a list, a
group or a mailbox, a `report_given` has the ability and a count, not the names:
"Calendar: 2 calendars". The name of a plugin, a tool server or a tool can stay.

### Shared permissions (0.45.0)

These additions are for the next Cingulate release. On a fleet grant, the
provider may add:

```json
{"fleet":{"grant_id":"<32 lowercase hex>","record_digest":"<64 lowercase hex>",
          "row_key":"<grant-payload/v1 derived row key>","computers":["<32 lowercase hex>"]}}
```

`computers` contains 1–64 distinct machine ids, sorted lexicographically.
Cingulate warns and discards malformed `fleet` metadata but keeps the local row. (0.87.0)
It then sets `removal_note`, so that the person reads before a removal that the permission
may also count on other computers and is only removed on this one.
A replacement keeps the provider `id` and has a new `grant_id`. (0.82.0) A row under
another `id` is another permission, even with the same `row_key`: the key names no
action, so the permission to use a plugin and the one to use a single tool of it
without asking share it. Before, such a row counted as the replacement of a removed one.

**List.** On `permissions.list_all`, Cingulate joins Connected Devices' statuses
by record id and digest, in batches of no more than 64 records. It preserves
`grant_id`, `record_digest` and `row_key`. Each object in `fleet.computers` has
`machine_id`, `name`, `name_source`, `state`, `reason`, `result_at_ms` and
`revision`. Names come from `callosum.computers_read` (`name_source: "paired"`)
and fall back to `Unknown computer ‹short id›` (`"unknown"`). (0.100.0) A computer that
Connected Devices doesn't name any more, for example because it left the account while a
removal waits for it, keeps the last name that it gave out (`"last_known"`). The same holds
for `computers` in the reply of `permissions.prepare`. Treat `name_source` as open text: a
reader that doesn't know the word shows the name.

- **(0.45.1)** `this_computer: true` appears only on the entry whose `machine_id` matches
  the id in Cingulate's daemon HELLO acknowledgement. It is omitted from all
  other entries. Apps use this marker rather than inferring the local computer.
- States and reasons pass through as given by Connected Devices; readers
  must not assume a closed vocabulary. A missing target answer is
  `unconfirmed`. Missing reason, signed result time or revision is `null`.
- **0.73.0:** `fleet.revoke_all: true` says that a revoke of this row with
  `scope: "all_computers"` is accepted: its guard provides both
  `grant-revoke-fleet/v1` and `grant-revoke/v1`, and the computer has the message
  bus. Offer "On all computers" only on such a row. The member is missing
  otherwise. It is also missing on a kept row whose removal on all computers was
  already asked for, and while the computer can't yet tell whether it has a
  message bus. Since 0.76.0 it is missing on a kept row with a listed
  replacement too, because such a removal is refused with `row_changed`: remove
  the kept grant on a computer that still has it. Approvals declares
  `permissions-revoke-all/v1`. Without it, a
  missing member means nothing. A guard can't set it; Approvals does.
- When a status read fails, affected rows carry `fleet_status_unavailable: true`.
  A still-listed grant can show `applied` on this computer based on the guard's
  inventory. A failed read does not infer a new `applied` or `removed` state for
  any other computer. `result_at_ms` is the answer's signed time, not the last
  read time. **(0.76.0)** All batches of one page share a limit of five seconds. After
  the first failure Approvals asks for no further batch, and it doesn't ask at all while
  the module list says that Connected Devices isn't ready, so rows of one page can differ
  in whether they carry the member.
- When available, `fleet_status_read_at_ms` records the last successful status
  read. `version` hashes the joined modules, including their status and name
  fields but excluding the last-read time. An unchanged response has no
  `modules` but can still carry `fleet_status_read_at_ms`.

**Revoke.** Operator surfaces may send:

```json
{"targets":[{"module":"plexus","id":"<provider row id>","row_key":"<optional>",
             "grant_id":"<required for a fleet row>"}],"scope":"this_computer"}
```

`scope` is `this_computer` or `all_computers`. Cingulate checks the current
provider inventory and makes one `operator.confirm` on the caller's route for
the entire set. It checks again after confirmation before sending any revoke.
A validation failure refuses the full set with its first error. A declined or
failed confirmation sends no revoke and returns `operator_confirmation_declined`
for every target. The single `{module, id}` form also affects only this computer.

| Refusal code | Meaning |
|---|---|
| `grant_id_required` | A fleet target did not carry its reviewed grant id. |
| `row_changed` | The reviewed fleet identity no longer matches the provider row. Reload before offering another revoke. |
| `scope_unsupported` | An `all_computers` target is not a fleet row on a guard that supports `grant-revoke-fleet/v1`. |
| `lift_required` | (0.78.0) The target is a [shared denial](#shared-denials). It is told before `scope_unsupported`. After a restart of Approvals, an `all_computers` target that also has `scope_unsupported` can get that code until the page was read once. |

The reply is `{results: [{module, id, row_key?, outcome, code?}]}`; the
outcomes retain their existing meaning. `this_computer` uses the existing direct
and, where supported, durable path. `all_computers` uses only the durable
path with the reviewed fleet identity (see [grant-revoke/v1](grant-revoke-v1.md)).
Only later list reads report outcomes from other computers.

(0.94.0) If Approvals can't save one of the removals, for example because the disk is full, and
earlier targets are already removed, that target has `outcome: "refused"`, the code
`permissions_unavailable` and Approvals' `causes`; the others have their own outcomes. Before, the whole
call failed with that error although some permissions were gone. If the first target can't be saved,
the whole call still fails and nothing was removed. See
[`one-of-several-not-saved.json`](../../test-vectors/causes-cingulate-v1/one-of-several-not-saved.json).

**(0.66.0)** Each `this_computer` result with `outcome: "pending"` may also
carry `message` on the same terms as the single reply. **(0.71.0)** So may each
`this_computer` result with `outcome` `revoked` or `stopping`.

**Kept rows.** Removal on this computer does not prove removal elsewhere.
Cingulate retains a snapshot from its revoke store when the guard no longer
lists the row. `revoke: {scope: "this_computer"}` leaves the grant's per-computer
states visible and allows promotion to `all_computers` when there is no replacement.
For `all_computers`, `revoke.computers` holds the removal record's states in the
same shape as `fleet.computers`; `revoke.record: {id, digest}` is absent until
the guard's confirmation carries the record. **(0.45.1)** Once Cingulate first verifies that
the removal record reports `applied` for every listed computer, it keeps the row
for 24 hours from that observation. The row carries `revoke.complete: true` and
the recorded `applied` states and signed `result_at_ms` values, even if a later
status read fails. It drops sooner if the provider lists a replacement, a row with
the same `id`. `revoke.complete` is omitted otherwise.

If the removal is not complete but every listed computer either reports the
grant `removed`, `expired`, or `superseded` or reports the removal `applied`,
the row drops without a completion marker. For a local revoke, only the other
computers count. An unanswered grant and a pending removal are independent facts.
**(0.76.0)** A kept row also drops at its own `expires_at_ms`, like any other row: the
permission then counts on no computer, whatever the computers last reported.
**(0.76.0)** Thirty days after the removal was asked for, a computer reported as
`unverifiable` with `not_paired` no longer keeps the row: it was sold, reinstalled or
unpaired, and its answer will never come. Until then the row shows that the removal
isn't confirmed there.

**(0.76.0)** If the module's list is [incomplete](#incomplete-permissions-0710), a
missing permission may only be one that the module couldn't read. Then no kept row
drops because of what the list lacks, and a kept row carries `revoke_pending` as long as
the module hasn't confirmed the removal. Show such a row as "Revoke pending", not as
removed here. Every reader gets the member, also one without `incomplete-permissions`.

**(0.65.0)** A kept `all_computers` row can carry `revoke.failed: {code}` when the
guard confirmed the local removal but could not confirm a removal reference and
will not retry. The record takes precedence in either arrival order: `failed`
never appears with `record` or `complete`. A valid `failed` is terminal for that
grant. The row offers no removal action and follows the same drop rule. Readers
show the known per-computer grant states from `fleet.computers`;
`revoke.computers` remains `unconfirmed` without a removal record. Neither app
shows the raw code. This field is not gated on a client feature.

**(0.76.0)** The code `no_removal_record` is Approvals' own: the guard confirmed the
removal on all computers without a removal record and without a reason. Show it to the
person like a guard's own code, with the text below. It isn't terminal: another request
for the row is sent to the guard again.

Name the source computer from the route that served the row: the local computer
for the local Desktop, and the computer the route reads from for the paired
Desktop and phone. `this_computer: true` still marks the source when it is listed,
but the grant may not list it. Recommended text:

> Revoked on ‹computer name›. It couldn't be confirmed elsewhere. Revoke it on any computer below where it's still active.

The local Desktop may say “this computer” instead of using the computer's name.

Ship Cingulate's fleet-row reader before providers send `fleet` metadata, and
keep multi-computer revokes off until the complete phone and desktop readers
are shipped and installed on both apps. See the
[served shared-permission vectors](../../test-vectors/permissions-fleet-v1/README.md).

The original contract-authored vectors remain byte-for-byte unchanged. Additive
`served-*` vectors in the same corpus are captured from Cingulate's real handler
with fake catalog entries and providers. Regenerate or check both sets with
`cargo run -p cingulate-vectors --example generate_vectors --locked` (add
`-- --check` to check without writing).

### Signing on the Permissions page (0.78.0)

Two things need a signature from the person where no card is open. Approvals declares
`permissions-sign/v1` and handles both the same way: it prepares the exact records,
the app shows and signs them, and Approvals sends them to the other computers.

- **Confirm:** a permission was given with a tap, and this computer asks for "Verify
  it's you" first. It doesn't count here until the person has confirmed it.
- **Allow again:** a "Don't allow" counts on several computers. Only a record that one
  of the person's devices signed ends it.

A provider lists the two kinds of rows below only where Approvals declares
`permissions-sign/v1`. An app declares the client feature `permissions-sign`.

<a id="rows-that-wait-for-verify-its-you"></a>

**Rows that wait for "Verify it's you".** The provider lists the permission like any
shared row, with one more member:

```json
{"id":"…","scope":"…",
 "fleet":{"grant_id":"…","record_digest":"…","row_key":"…","computers":["…"]},
 "waiting":{"reason":"needs_check"}}
```

- The permission doesn't count on this computer. An app without the feature would show
  it as one in force, so it doesn't get the row. Both forms of the list have their own
  `version`.
- `needs_check` is the only reason. Approvals removes other members of `waiting`. It
  drops the whole row, for every app, when the reason is another one or when `fleet`
  is missing or can't be read: without `waiting`, the row would look like a permission
  in force. A `waiting` on a row with an `effect` is removed and the row stays. A
  warning is logged once per module.
- While Connected Devices doesn't answer, this computer's state is `unconfirmed`, not
  `applied` as for other listed rows.
- It is removed like any other shared permission.

<a id="shared-denials"></a>

**Shared denials.** A denial that counts on several computers has `effect: "deny"` and:

```json
"fleet":{"deny_id":"…","record_digest":"…","row_key":"…","computers":"fleet"}
```

- `computers` is a list, as for a permission, or `"fleet"`: every computer of the
  person, also those that are added later. `deny_id` stands in the place of
  `grant_id`, so that nobody can name a denial in the removal of a permission.
  `row_key` is the one of [deny-payload/v1](deny-payload-v1.md). A `fleet` member with
  both ids, or with a `deny_id` that can't be read, is dropped and the row stays a
  denial.
- In a served list, each entry of `computers` has the computer's name and state, as
  for a permission. For `"fleet"` the word stays, and `fleet.states` holds the same
  objects for the computers that Connected Devices knows now. When their state can't
  be read, `states` is missing and the row has `fleet_status_unavailable: true`. An
  empty `states` means that no computer is known yet.
- `line` (0.79.0) is an optional string beside `fleet`: one sentence for this row,
  with the wording from `permissions.prepare` for a lift. An app can follow
  `stopped_by` to show the sentence of the denial that stops a permission.
  Approvals, not the provider, writes `line` from the row's checked record. The
  denial stays listed without `line` when the record can't be read or doesn't
  match. Approvals declares `permissions-sign-line/v1` when it can write `line`.
  Agent and project names are resolved for each list; subject names are those
  supplied when the record was read. A new or changed sentence changes `version`.
- An app without `permissions-sign` gets the row without `fleet` or `line`, as an
  ordinary denial.
- `permissions.revoke` refuses such a row with `lift_required` in every form and
  scope, before anybody is asked and before anything changes. The row never has
  `fleet.revoke_all`. A denial on this computer only is removed as before.

#### `permissions.prepare`

```json
{"action":"confirm","clientFeatures":["permissions-sign"],
 "targets":[{"module":"plexus","id":"…","record_digest":"…"}]}
```

`action` is `confirm` or `lift`. A call has 1–64 targets (32 before 0.82.0), each row once; the
`record_digest` is the one that the person saw. The callers are those of
`permissions.revoke`. It is a query: nothing is stored, and a person who cancels has
changed nothing.

Approvals reads every row and its container again and builds the records from those
containers. It never takes more from the caller than ids and digests.

```json
{"records":[{"record_b64url":"…","payload_b64url":"…","card":{…},
             "lines":["Cedar may send email with Gmail to anna@example.com."]}],
 "names":{"agent-cedar":"Cedar"},
 "subject_names":{"connection:gmail-1":"Gmail"},
 "publish_accepts":["subject_names"],
 "computers":{"10000000000000000000000000000000":{"name":"Studio","name_source":"paired"}}}
```

- **It counts records, not rows.** Several rows can belong to one record. Targets with
  the same digest give one new record, and the person signs all of it. When `lines`
  has more entries than rows were pressed, say so.
- **`confirm`** gives a new `fleet-grant/v1` for each record with the same rows,
  computers and end. `replaces` holds the old id and every id that the old permission
  replaced itself: where it still waits, it never took effect, so those would otherwise
  stay in force there beside the confirmation. It is issued now, but never dated before
  the old permission: otherwise a removal dated between the two would end the
  confirmation and spare the old one. It can be delivered for 7 days from then. A
  permission takes 16 ids in `replaces`; with more, the call refuses with
  `elicitation_request_too_large`. Its id is the first 32 hex digits of `SHA-256("ck-confirm/v1:" + <old record digest>)`.
  So two devices that confirm at the same time make one permission, not two.
- **`confirms`** stands in each record of a confirmation (0.81.0) and holds the old one:
  `{"grant_id":"…","record_b64url":"…","payload_b64url":"…"}`. Check the new record against
  it before the person signs, because a computer in the wrong hands could add to it: the
  SHA-256 of the old record is the `record_digest` that the person pressed, the old
  payload fits the old record, the new payload has the same decision, rows with their
  actions, computers and end, and its `replaces` holds the old id, the ids that the old
  payload replaced, and no other. Refuse to sign if anything differs. An older Approvals
  leaves the member out.
- **`lift`** gives a `fleet-deny-lift/v1` for each issuer and each set of `computers`,
  because a lift addresses exactly the computers of its denials. It is never dated
  before one of them. `denies` stands in the place of `payload_b64url` and `card`, in
  the order of the record's `lifts`:

  ```json
  {"record_b64url":"…","lines":["No Fonso may send email with Gmail to press@example.com."],
   "denies":[{"deny_id":"…","record_b64url":"…","payload_b64url":"…",
              "lines":["No Fonso may send email with Gmail to press@example.com."]}]}
  ```

- `lines` holds one sentence for each row of the record. For a lift they say what isn't
  allowed now, so introduce them as what the person allows again. A denial has its own
  `lines`, and the record's `lines` holds those of all its denials.
- `names` gives names by agent id. `subject_names` gives them by subject id and is
  missing when there are none. With them an app can make the same sentences itself
  from the signed bytes, using `cingulate-grant`. `computers` names every computer in
  the records.
- Don't refuse a record because `lines` or `card` differ from what the app would write
  itself. The app and the computer can have different versions of `cingulate-grant`,
  which may word or order the same permission differently. Neither is signed; the
  record and its payload are.
- (0.79.0) `publish_accepts: ["subject_names"]` says the app can pass those subject
  names to [`fleet.record_publish`](consent-requester-v2.md#fleetrecord_publish-0780)
  for the history. It is present for both actions when the reply has records.
- Show every line and the computers' names before the person presses. With more than 64
  rows, "Confirm all" takes the first 64 and says how many are left.

A target that can't be prepared refuses the whole call, and nothing is prepared:

```json
{"outcome":"refused","code":"row_changed","targets":[{"module":"plexus","id":"…"}]}
```

`targets` names every target with that code, so that the app can go on with the
others. When targets have different problems, the reply names the first code of this
table:

| `code` | Meaning |
|---|---|
| `not_a_provider` | The module holds no permissions. |
| `module_unreachable` | The module's list or its `permissions.record` can't be read now. |
| `row_changed` | The row is gone, has another record, or isn't one that this action fits: for `confirm` one that waits, for `lift` a shared denial. Also when the permission has ended, even while Approvals was looking up names, and when the module's container can't be read, doesn't hold the row or is another module's. Read the list again. |
| `record_not_ready` | (0.82.0) Only for `lift`: the module lists the denial, but doesn't have its signed record yet. A denial counts on its own computer at once and gets its signature a little later, normally within seconds. Say that it can be lifted in a moment. |
| `dated_ahead` | (0.85.0) Only for `lift`: the device that wrote the denial had a clock that was ahead. The denial counts at once, but a lift may not be older than its denial and would count only from that date on. The reply has `from_ms`, Unix milliseconds: from then on all `targets` can be lifted. Say from what time, and that a device has a wrong clock. |

A request of another shape, with more than 64 targets or without the client feature,
refuses with the error `elicitation_invalid_request`. Permissions that are too long for
one `fleet.record_publish` call once they are signed refuse with
`elicitation_request_too_large`: prepare fewer at once.

**Sign and send.** The app signs `record_b64url` with the key that needs "Verify it's
you", and sends all containers in one call of
[`fleet.record_publish`](consent-requester-v2.md#fleetrecord_publish-0780), which takes
all of them or none.

- One permission: its own signature. Several permissions:
  [one signature over the list](consent-phone-v2.md#one-signature-for-a-whole-card-0750).
- Each lift has its own signature. Modules with `cortexkit-fleet-records` older than 0.2.7
  refuse a signature list on a lift, so Approvals takes none. "Allow again" therefore belongs to one row, which is one record and one press.
  Don't offer it for several rows at once.
- When another device was faster with the same confirmation, the reply has
  `stays_b64url`: go on with that record.

The page then shows the state of each computer, as for every shared permission. See the
[served samples](../../test-vectors/permissions-sign-v1/README.md).

### Shared secret permissions

After a computer switches to fleet permissions, the Credential Vault lists the
fleet secret grants that serve on this computer as shared rows, the same way
it lists shared bot grants: one row per `row_key`, `id: "fleet:<row_key>"`, with the
`fleet` member above. It lists only its own grants. A copy that serves on
another computer is that computer's row, and this computer's page shows the
other computers' state through `fleet.computers`. A local `once` or `session`
approval keeps its existing secret-grant row shape.

A row held by an agent adds the coverage the person approved to its holder:

```json
{"holder":{"kind":"agent","agent_id":"<head>","workers":false}}
```

- `workers` is present on every agent-held secret row: `false` covers only that
  Fonso, and `true` covers the Fonso and all its workers. A row without
  `workers` keeps its existing meaning. The top-level `agent_id` stays the
  head, so `permissions.list {agent_id}` finds both coverages.
- The two coverages have different row keys (`agent:` and `agent+workers:`),
  so they are separate rows with separate `fleet:` ids, and a revoke removes
  exactly the coverage shown.
- Readers show "Covers only this Fonso, not its workers." or "Covers the Fonso
  and all its workers.", as on the grant card.
- An automation-held row keeps the flow holder.

Cingulate reads shared rows only through their `fleet` member and passes the
holder and subject through unchanged, so secret rows join, revoke and keep
exactly as shared bot rows do. `permissions.revoke {id: "fleet:<row_key>"}`
with `scope: "this_computer"` takes the vault's signed removal on this computer.
`all_computers` takes the durable path above.

### Ambiguous drops

`permissions.revoke` is a `mutate` operation, so a phone call crossing Callosum
is ledgered by the federation's effects-v1 ledger: exactly once, with
`effect_status` to learn the outcome of a call whose reply was lost (Callosum
`docs/fed-wire.md`, the `effects-v1` feature and `effect_status` /
`effect_status_result`, §8.8). After an ambiguous drop the caller reads
`effect_status`, or reloads `permissions.list_all`. It never resends blind. The
phone never removes a row optimistically: a row leaves the page only when a read
no longer lists it.

## Requirements on Callosum's expose profiles

For CALLO's Callosum expose profiles:

- `permissions.list_all` reaches cingulate from the `phone` and `sim` profiles.
- `permissions.revoke` reaches cingulate from the `phone` profile only. It is a
  mutating operation, and simulators carry query operations only (design.md,
  "Simulators can't answer").
- `permissions.went_back_seen` reaches cingulate from the `phone` profile only,
  for the same reason as `permissions.revoke` (it is a `mutate` operation, and
  simulators must not close the notice).
