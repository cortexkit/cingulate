# Status

Cingulate is the consent module: it serves `consent/v1`,
stores consent cards and records their outcome. Design rationale:
[design.md](design.md). The [danger option group](contracts/danger-option-group.md)
contract is written ahead of implementation. Cingulate serves the aggregator
side of [permissions/v1](contracts/permissions-v1.md); grant-holding providers
serve the capability itself.

Version 0.15.0 adds [presence/v1](contracts/presence-v1.md), a separate memory-only
map of phone and local-app activity. It does not alter card authorization or
add delivery fields to consent streams. Summaries and routing decisions come
from the published `cortexkit-presence` crate, which core uses too. Generated samples
and their checksum manifest live in `crates/cingulate-vectors/presence-v2`.

Operator surfaces are stamped phone routes and daemon-recognized `operator_app`
desktop routes. Plain local programs keep their requester operations but have
no operator authority. Since 0.32.0 the trusted Alfonso desktop can also read
and answer [vault cards](contracts/consent-phone-v2.md#desktop-vault-approvals-0320):
secret use (including local use), flow installs carrying secrets, and manifest
binding. For Allow it asks the vault first; Cingulate records only the choice.
Notices still mark these cards phone-only. Since 0.52.0 the trusted
Alfonso desktop also answers the config-plan cards of its own computer, with a signed statement.

Version 0.30.0 requires the computer's own confirmation for `run_once` on
[sandbox-escape cards](contracts/consent-requester-v2.md#sandbox-escape-requester-0280)
answered in the verified Alfonso desktop app. A failed check does not settle the
card. Desktop declines do not prompt, and phone approvals are unchanged.

Version 0.13.1 accepts [forwarded v2 vault statements](contracts/consent-requester-v2.md#forwarded-secret-statements-v2-0131)
on `secret_use` and flow-install cards: the v1 statement plus `asking_member_id`,
naming the paired computer that asked. v1 is unchanged. Tests live in
`crates/cingulate-vectors/tests/secrets/forwarded_secrets.rs`; vectors in
`secret-use-approval-v2` and `flow-install-secrets-v2`.

Version 0.13.0 adds [flow-install secret approvals](contracts/consent-requester-v2.md#flow-install-secret-approvals-0130)
under `flow-install-secrets/v1`: core files paired `flow_identity` and `secrets`
inside the otherwise opaque install body. Closed canonical vault statements
must match that identity and offer only `version`. Supported phones and the
trusted desktop use the `secret-use-approval` client feature. A phone Allow
binds every request/digest exactly once to a version-duration envelope
with zero grant expiry and the answering phone's fingerprint. The earliest
statement deadline bounds even a no-expiry filing; an earlier filed expiry wins,
and timeout always denies. No migration is needed: existing JSON records,
answer bindings and retained secret-card visibility flags suffice. Generated
vectors and focused tests live in `flow-install-secrets-v1` and
`crates/cingulate-vectors/tests/grants/flow_install_secrets.rs`.

Version 0.12.0 introduced [vault `secret_use` approvals](contracts/consent-requester-v2.md#vault-secret-use-requester-0120).
Scoped AFT/Cerebellum routes file closed canonical statements; feature-enabled
phones answer with the exact vault envelope. Card records bind its SHA-256,
duration and per-item decisions. Late answers after statement expiry are refused.

## What v1 does

### Operations

The module `cingulate` (binary `ck-cingulate`, `crates/ck-cingulate`) declares
`consent/v1`, `presence/v1` and 28 management operations (`OPERATIONS` and
`manifest()` in `crates/ck-cingulate/src/lib.rs`):

| Operation | Kind | Who may call (`Handler::dispatch` in `lib.rs`; presence gates in `presence.rs`) |
|---|---|---|
| `presence.report` | mutate | Callosum's paired-phone route, verified local operator app, or local `direct` while the development switch is enabled. The route decides who may report and the device kind; only a development-switch `direct` caller names its own app. |
| `presence.get` | query | Core (`reserved:prefrontal`) and local operator-standing callers. |
| `presence.watch` | query/watch | Same readers as get; current summary followed by coalesced changes, including expiry. |
| `consent.request` | mutate | An allowlisted requester for its card kind (`Stamp::allowed_kind`, `lib.rs:104-113`; checked in `identity`, `lib.rs:495-497`). |
| `consent.get` | query | The owner (snake_case requester projection), or an operator surface (camelCase surface projection by `elicitationId`). |
| `consent.picked_grants` | query | Operator surfaces with `option-grant`: the permissions that the ticked options of a card would sign. |
| `consent.card_check` | query | Reserved modules on a route of their own: whether everyday cards need "Verify it's you" now. |
| `consent.app_features` | query | The same modules: which of the asked card features each of the person's apps lacks (`app_features.rs`). The apps are remembered from their `clientFeatures` on `consent.list_pending` and `consent.watch_pending`. |
| `consent.await` | query | The owner. Bounded wait, at most 120 s (`lib.rs:626`). |
| `consent.answers`, `consent.ack` | query, mutate | The owner's cursor feed of settled cards. |
| `consent.report_execution` | mutate | The owner, after a granted card was acted on. |
| `consent.withdraw` | mutate | The owner settles its own pending card. |
| `consent.watch_pending` | query/watch | Stamped operator routes, subject to each card kind's route and renderer requirements. |
| `consent.answer` | mutate | Stamped operator routes, subject to each card kind's answer requirements. |
| `consent.list_pending` | query | Stamped operator routes, with the same card visibility rules as the watch. |
| `permissions.prepare` | query | The callers of `permissions.revoke`: the records that a person signs to confirm permissions or to lift shared denials. |
| `fleet.record_publish` | mutate | Operator surfaces and `reserved:entorhinal`: queue permissions, and lifts of shared denials, that were signed without a card. |
| `consent.history` | query | The readers of `consent.list_pending`. |
| `consent.history_delete` | mutate | The same, after "Verify it's you". |
| `consent.outcomes` | query | `reserved:prefrontal` only; preserves `requester_ref`, includes `single_use` and `late` only when true. Readers use `consent-outcomes-late/v1` to interpret absent `late` (`lib.rs:588-592`). |

Identity comes only from the daemon's route stamp (`Stamp`, `lib.rs:73-123`);
no request field names a requester or subject. The owner of a card is the pair
`[principal, bind session]` (`Stamp::owner`, `lib.rs:101-103`). Carrier
requesters (`reserved:cerebellum`, `reserved:plexus`, `reserved:entorhinal`) must
carry an agent on the stamp, or they are refused (`lib.rs:498-504`).
Since 0.13.3, subjects append `in project <name>` using only the filing route's daemon-stamped `project_id` and Entorhinal's registry (aliases followed; if the project is gone or no name can be read, show the raw stamped id); card `scope` stays opaque, and unstamped subjects are unchanged.

### Package cards and bounded feeds

`reserved:basal` and `reserved:prefrontal` may raise `package` and `flow_install`
cards.
Package payloads are typed and closed; an invented sample package request is
SHA-256 checked in `test-vectors/consent-package-card-v1/`. The consent envelope
limit is 1,310,720 bytes with `elicitation_request_too_large` on overflow, and a card
may have at most 2 MiB when it is read.
The phone's pending list omits package script and manifest bodies; answers and
outcomes keep them, because their readers check the answered card against what
they sent. All three page below 3 MiB, with continuations documented in
`crates/ck-cingulate/README.md`.
A full card remains readable through `consent.get`; existing non-package phone
projections and pinned corpus bytes are unchanged.

### Store

`crates/cingulate-store` holds cards in SQLite through `cortexkit-store`
(connection, WAL, single-writer lease). Migration 1 creates the card and answer
tables; migration 2 seeds a persistent `el_` id counter. Card ids, positions in the
answer feeds and versions of the change log are never given out twice, also not
after a backup was restored: each new number is at least the current time in
milliseconds (`crates/cingulate-store/src/numbers.rs`). They only grow, with gaps. Settled cards are retained for 24
hours (`RETENTION_MS` in `crates/cingulate-store/src/lib.rs`) and then read as
tombstones: an acknowledged one goes at once, any other 30 days after the
settlement. Statements that run every second or for every list use partial indexes,
so they don't take longer with every closed card. Every answer also gets a short
entry in `answer_history`, which nothing deletes (`crates/cingulate-store/src/history.rs`,
[design](design.md#answer-history)); no operation reads it yet. The store's own contract is in
`crates/cingulate-store/README.md`.

### Lifecycle

- A card is `pending`, then exactly one of `answered`, `expired` or `withdrawn`;
  the first settlement wins.
- Every card defaults to a decline with `on_expiry: deny`, so silence never grants
  (`ConsentRequest::validate`, `crates/cingulate-decode/src/lib.rs:262-272`).
- Expiry is applied by a sweep on a timer, on open (downtime expiry), and before
  every read or answer.
- A `dedup_key` refreshes a matching pending card instead of filing a new one; a
  content change withdraws the old card and files the new one atomically. Only a
  card with a sign-in button takes a new text in place, because none of its answers
  allows anything (0.74.0).
- Each new card and each settlement sends a pointer (`{elicitationId, kind,
  eventAtMs, machineId?}`, never card content) through the `Notifier`, only after
  the commit (`Handler::pointer`, `lib.rs:472-482`).
- Every card is answerable from any of the person's paired devices; there is
  no machine-scoped card.

## Which tests prove each part

| Part | Tests |
|---|---|
| Request decoding and the refusal order | `crates/cingulate-decode/tests/decoding.rs`; `crates/cingulate-decode/tests/corpus.rs` against `test-vectors/elicitation-request-v1/` |
| Store: migrations, lease, ids, first-settlement-wins, expiry, dedup, feeds, ack, retention, rollback | `crates/cingulate-store/tests/lifecycle.rs` |
| Answer history: an entry for every kind of card and request, what is never in one, size limit, takeover of older answers | `crates/cingulate-store/src/history/tests.rs` |
| Module: manifest, envelope, admission per op, allowlist, answer surfaces, await, timer, notifier ordering, lease retry | `crates/ck-cingulate/tests/module.rs` (for example `owner_principal_and_operator_refusals_write_nothing`, `allowlist_table_identity_and_order`, `at_console_filing_is_refused_as_an_unknown_member`, `ordinary_card_is_answerable_from_every_paired_surface`, `notifier_is_awaited_after_commit_and_errors_do_not_fail_ops`) |
| Real daemon transport: registration/catalog, unlisted requester refusal, scoped carrier ownership and epoch isolation, direct answer refusal | `crates/ck-cingulate/tests/live_daemon.rs`; daemon and SDK module serve in process over authenticated TCP, with scratch connection files and stores and seeded supervisor nonce records |
| Exact current SDK/protocol release pins and lockfile resolutions | `crates/ck-cingulate/tests/dependencies.rs::current_subc_releases_are_exactly_pinned_and_locked` |
| Wire compatibility with core's shapes | `crates/cingulate-vectors/tests/wire/records.rs`, `wire/requester.rs`, `cards/consent.rs`, against `test-vectors/elicitation-records-v1/`, `elicitation-requester-v1/`, `consent-records-v1/` |
| Corpus integrity | `crates/cingulate-vectors/tests/wire/pins.rs` |
| Danger option group and permissions/v1 contracts (vectors only) | `crates/cingulate-vectors/tests/wire/contracts.rs`; `cargo run -p cingulate-vectors --example generate_vectors --locked -- --check` |

The gates are in [CONTRIBUTING.md](../CONTRIBUTING.md). All tests use scratch stores under the
system temp directory.

## Placement and what is left

- **Placement.** `ck-cingulate` runs as the `cingulate` module under the subc
  daemon and owns the live cards; the phone reads them through `consent.*`. The
  bullets below record what is still left.
- **Attested stamp fields.** The production adapter now reads the SDK's daemon
  `RouteBindRequest.scope`: bind session is `[owner, ref, epoch]` serialized as
  JSON, and carried agent is `attributes.agent_id`. Scoped Cerebellum, Plexus
  and Entorhinal requests can therefore carry their subjects in production.
  Unscoped routes keep the previous empty identity and fail closed for carriers.
  Operator answers require either a daemon-stamped `operator_app`, or
  `reserved:callosum` **and** a bind identity harness with the literal prefix
  `fed-phone:` (phone) or `fed-app:` (the desktop app on a paired computer). Other
  paired device classes cannot answer.
  Live-daemon tests now exercise scope sync, carrier admission, stamped bind
  sessions, subject propagation and cross-epoch owner isolation. Direct routes,
  including a forged phone harness, cannot answer. No actual Callosum or paired
  phone is present in this fixture: the positive `reserved:callosum` plus
  `fed-phone:` case remains covered by existing bind-adapter unit tests, not by
  a fabricated phone identity. Supervisor nonce records are seeded for the
  in-process scope owner and carriers, so supervised spawning remains untested.
- **Config.** The manifest's config schema is an empty object. Production uses
  wall time, names of Fonsos and projects from Entorhinal (`production_options` in
  `main.rs`; a card shows the raw id only while a name can't be read) and a no-op
  notifier (no pushes until Callosum's `surface-notify/v1` exists).
- **Push sender switch.** Core still sends card push notifications. Cingulate's
  notifier takes over after the computer's notification key moves into the
  Claustrum vault, the phone can open authenticated (HPKE Auth mode) pushes, and
  Callosum admits `reserved:cingulate` on `push_submit`, in that order.
- **Not built:** the phone and desktop presence reporters (Cingulate serves
  `presence/v1` from 0.15.0, with tagged samples to build against).

## Who consumes which operations

| Consumer | Operations | Where the code or vectors show it |
|---|---|---|
| prefrontal | Requester of `flow_install` and `package` cards; the only reader of `consent.outcomes`, from which it delivers notices to its heads; the client whose `elicitation.*` relays cut over | `allowed_kind` (`lib.rs:109`); `consent.outcomes` admission (`lib.rs:588-592`); `test-vectors/elicitation-requester-v1/README.md` (the requester operation shapes core uses) |
| Callosum and the phone | `consent.list_pending`, `consent.history`, surface `consent.get`, `consent.answer` | `reserved:callosum` and the daemon-stamped phone route establish `operator_surface` (`Stamp::from_bind`); `test-vectors/elicitation-records-v1/` and `consent-records-v1/` pin the phone projections |
| Plexus | Requester of `consent` cards as a carrier, then owner ops | `allowed_kind` (`lib.rs:106`), carrier check (`lib.rs:498-504`); `test-vectors/elicitation-requester-v1/README.md` names `reserved:plexus` as the requester |
| Basal | Requester of `flow_decision`, `flow_install`, and `package` cards, then the owner of those cards (reads their answers with `consent.answers`, reports with `consent.report_execution`) | `REQUESTER_ADMISSIONS` in `crates/ck-cingulate/src/lib.rs` |
| Cerebellum, Entorhinal | Requesters of `consent` cards as carriers | `allowed_kind` (`lib.rs:106`) |
| Verified desktop apps | Ordinary operator cards | Daemon `operator_app` bind stamp in `Stamp::from_bind` |
| Local `direct` callers | Requester of `consent` cards, labelled "an unverified local process" | `allowed_kind` and the route label |

## Known gaps

An operation admitted on a plain `direct` route proves only that the caller runs
as the operator's user. The route alone does not grant operator authority.
- **Direct permissions calls.** The [permissions/v1](contracts/permissions-v1.md)
  contract allows a local process to call a provider directly to revoke a grant,
  which only narrows authority. When the call goes through Cingulate, Cingulate
  requires daemon confirmation before queueing or forwarding the revoke. A
  `direct` call to Cingulate's `permissions.list_all` still does not prove that
  a person acted.
