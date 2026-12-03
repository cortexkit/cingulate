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
and their checksum manifest live in `crates/cingulate-vectors/presence-v1`.

The default operator surfaces are phone routes and daemon-recognized
`operator_app` desktop routes. Development installations may also admit plain
local programs (`Principal::Direct`) with the default-off `dev-local-operator`
Cargo feature. Local answers have no device fingerprint; permission answer audits
retain `direct`. Signed-statement cards keep their phone-only rules, including
secret-use cards and flow installs carrying secrets. Public release builds must
omit the feature. Version output and health detail expose its build-time state;
the `DEVELOPMENT_LOCAL_OPERATOR` environment variable has no effect. See the
[development build command](../crates/ck-cingulate/README.md#development-local-operator).

Version 0.30.0 requires the computer's own confirmation for `run_once` on
[sandbox-escape cards](contracts/consent-requester-v2.md#sandbox-escape-requester-0280)
answered in the verified Alfonso desktop app. A failed check does not settle the
card. Desktop declines do not prompt, and phone approvals and development-only
local answers are unchanged.

Version 0.13.1 accepts [forwarded v2 vault statements](contracts/consent-requester-v2.md#forwarded-secret-statements-v2-0131)
on `secret_use` and flow-install cards: the v1 statement plus `asking_member_id`,
naming the paired computer that asked. v1 is unchanged. Tests live in
`crates/cingulate-vectors/tests/forwarded_secrets.rs`; vectors in
`secret-use-approval-v2` and `flow-install-secrets-v2`.

Version 0.13.0 adds [flow-install secret approvals](contracts/consent-requester-v2.md#flow-install-secret-approvals-0130)
under `flow-install-secrets/v1`: core files paired `flow_identity` and `secrets`
inside the otherwise opaque install body. Closed canonical vault statements
must match that identity and offer only `version`. Supported phone routes alone
see and answer these cards, using the `secret-use-approval` client feature.
An allow binds every request/digest exactly once to a version-duration envelope
with zero grant expiry and the answering phone's fingerprint. The earliest
statement deadline bounds even a no-expiry filing; an earlier filed expiry wins,
and timeout always denies. No migration is needed: existing JSON records,
answer bindings and retained secret-card visibility flags suffice. Generated
vectors and focused tests live in `flow-install-secrets-v1` and
`crates/cingulate-vectors/tests/flow_install_secrets.rs`.

Version 0.12.0 introduced [vault `secret_use` approvals](contracts/consent-requester-v2.md#vault-secret-use-requester-0120).
Scoped AFT/Cerebellum routes file closed canonical statements; feature-enabled
phones answer with the exact vault envelope. Card records bind its SHA-256,
duration and per-item decisions. Late answers after statement expiry are refused.

## What v1 does

### Operations

The module `cingulate` (binary `ck-cingulate`, `crates/ck-cingulate`) declares
`consent/v1`, `presence/v1` and seventeen management operations (`OPERATIONS` and
`manifest()` in `crates/ck-cingulate/src/lib.rs`):

| Operation | Kind | Who may call (`Handler::dispatch` in `lib.rs`; presence gates in `presence.rs`) |
|---|---|---|
| `presence.report` | mutate | Callosum's paired-phone route, verified local operator app, or local `direct` while the development switch is enabled. The route decides who may report and the device kind; only a development-switch `direct` caller names its own app. |
| `presence.get` | query | Core (`reserved:prefrontal`) and local operator-standing callers. |
| `presence.watch` | query/watch | Same readers as get; current summary followed by coalesced changes, including expiry. |
| `consent.request` | mutate | An allowlisted requester for its card kind (`Stamp::allowed_kind`, `lib.rs:104-113`; checked in `identity`, `lib.rs:495-497`). |
| `consent.get` | query | The owner (snake_case requester projection), or an operator surface (camelCase surface projection by `elicitationId`). |
| `consent.await` | query | The owner. Bounded wait, at most 120 s (`lib.rs:626`). |
| `consent.answers`, `consent.ack` | query, mutate | The owner's cursor feed of settled cards. |
| `consent.report_execution` | mutate | The owner, after a granted card was acted on. |
| `consent.withdraw` | mutate | The owner settles its own pending card. |
| `consent.watch_pending` | query/watch | Operator routes (including local `direct` during development); secret-use cards and flow installs carrying secrets are visible only to `reserved:callosum` routes whose harness is `fed-phone:` plus 32 lowercase hex and whose client advertises `secret-use-approval`. |
| `consent.answer` | mutate | Operator surfaces only (`operator`, `lib.rs:279-288`). |
| `consent.list_pending` | query | Operator surfaces only. |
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
limit is 1,310,720 bytes with `elicitation_request_too_large` on overflow.
The phone's pending list omits package script and manifest bodies; answers and
outcomes keep them, because their readers check the answered card against what
they sent. All three page below 3 MiB, with continuations documented in
`crates/ck-cingulate/README.md`.
A full card remains readable through `consent.get`; existing non-package phone
projections and pinned corpus bytes are unchanged.

### Store

`crates/cingulate-store` holds cards in SQLite through `cortexkit-store`
(connection, WAL, single-writer lease). Migration 1 creates the card and answer
tables; migration 2 seeds a persistent `el_` id counter, so card ids are never
reused (`crates/cingulate-store/migrations/`). Settled cards are retained for 24
hours (`RETENTION_MS`, `crates/cingulate-store/src/lib.rs:19`) and then read as
tombstones until pruned. The store's own contract is in
`crates/cingulate-store/README.md`.

### Lifecycle

- A card is `pending`, then exactly one of `answered`, `expired` or `withdrawn`;
  the first settlement wins.
- Every card defaults to a decline with `on_expiry: deny`, so silence never grants
  (`ConsentRequest::validate`, `crates/cingulate-decode/src/lib.rs:262-272`).
- Expiry is applied by a sweep on a timer, on open (downtime expiry), and before
  every read or answer.
- A `dedup_key` refreshes a matching pending card instead of filing a new one; a
  content change withdraws the old card and files the new one atomically.
- Each new card and each settlement sends a pointer (`{elicitationId, kind,
  eventAtMs, machineId?}`, never card content) through the `Notifier`, only after
  the commit (`Handler::pointer`, `lib.rs:472-482`).
- `at_console` cards are answerable only from a stamp carrying that machine id;
  otherwise `user_not_at_console`.

## Which tests prove each part

| Part | Tests |
|---|---|
| Request decoding and the refusal order | `crates/cingulate-decode/tests/decoding.rs`; `crates/cingulate-decode/tests/corpus.rs` against `test-vectors/elicitation-request-v1/` |
| Store: migrations, lease, ids, first-settlement-wins, expiry, dedup, feeds, ack, retention, rollback | `crates/cingulate-store/tests/lifecycle.rs` |
| Module: manifest, envelope, admission per op, allowlist, console gates, await, timer, notifier ordering, lease retry | `crates/ck-cingulate/tests/module.rs` (for example `owner_principal_and_operator_refusals_write_nothing`, `allowlist_table_identity_and_order`, `console_machine_request_and_answer_gates`, `notifier_is_awaited_after_commit_and_errors_do_not_fail_ops`) |
| Real daemon transport: registration/catalog, unlisted requester refusal, scoped carrier ownership and epoch isolation, direct answer refusal | `crates/ck-cingulate/tests/live_daemon.rs`; daemon and SDK module serve in process over authenticated TCP, with scratch connection files and stores and seeded supervisor nonce records |
| Exact current SDK/protocol release pins and lockfile resolutions | `crates/ck-cingulate/tests/dependencies.rs::current_subc_releases_are_exactly_pinned_and_locked` |
| Wire compatibility with core's shapes | `crates/cingulate-vectors/tests/records.rs`, `requester.rs`, `consent.rs`, against `test-vectors/elicitation-records-v1/`, `elicitation-requester-v1/`, `consent-records-v1/` |
| Corpus integrity | `crates/cingulate-vectors/tests/pins.rs` |
| Danger option group and permissions/v1 contracts (vectors only) | `crates/cingulate-vectors/tests/contracts.rs`; `cargo run -p cingulate-vectors --example generate_vectors --locked -- --check` |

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
  No console machine source exists yet: `at_console` answers remain fail-closed.
  Operator answers require `reserved:callosum` **and** a bind identity harness
  with the literal `fed-phone:` prefix; other paired device classes cannot answer.
  Live-daemon tests now exercise scope sync, carrier admission, stamped bind
  sessions, subject propagation and cross-epoch owner isolation. Direct routes,
  including a forged phone harness, cannot answer. No actual Callosum or paired
  phone is present in this fixture: the positive `reserved:callosum` plus
  `fed-phone:` case remains covered by existing bind-adapter unit tests, not by
  a fabricated phone identity. Supervisor nonce records are seeded for the
  in-process scope owner and carriers, so supervised spawning remains untested.
- **Config.** The manifest's config schema is an empty object. Production
  `Options` use wall time, an unavailable resolver (no Entorhinal names; cards
  show raw agent ids) and a no-op notifier (no pushes until Callosum's
  `surface-notify/v1` exists) (`Options::default`, `lib.rs:192-205`).
- **Push sender switch.** Core still sends card push notifications. Cingulate's
  notifier takes over after the computer's notification key moves into the
  Claustrum vault, the phone can open authenticated (HPKE Auth mode) pushes, and
  Callosum admits `reserved:cingulate` on `push_submit`, in that order.
- **Not built:** the phone and desktop presence reporters (Cingulate serves
  `presence/v1` from 0.15.0, with tagged samples to build against) and holding
  `at_console` cards until unlock.

## Who consumes which operations

| Consumer | Operations | Where the code or vectors show it |
|---|---|---|
| prefrontal | Requester of `flow_install` and `package` cards; the only reader of `consent.outcomes`, from which it delivers notices to its heads; the client whose `elicitation.*` relays cut over | `allowed_kind` (`lib.rs:109`); `consent.outcomes` admission (`lib.rs:588-592`); `test-vectors/elicitation-requester-v1/README.md` (the requester operation shapes core uses) |
| Callosum and the phone | `consent.list_pending`, surface `consent.get`, `consent.answer` | `reserved:callosum` and the literal `fed-phone:` harness prefix retain `operator_surface` independently of the local development switch (`Stamp::from_bind`); `test-vectors/elicitation-records-v1/` and `consent-records-v1/` pin the phone projections |
| Plexus | Requester of `consent` cards as a carrier, then owner ops | `allowed_kind` (`lib.rs:106`), carrier check (`lib.rs:498-504`); `test-vectors/elicitation-requester-v1/README.md` names `reserved:plexus` as the requester |
| Basal | Requester of `flow_decision`, `flow_install`, and `package` cards, then the owner of those cards (reads their answers with `consent.answers`, reports with `consent.report_execution`) | `REQUESTER_ADMISSIONS` in `crates/ck-cingulate/src/lib.rs` |
| Cerebellum, Entorhinal | Requesters of `consent` cards as carriers | `allowed_kind` (`lib.rs:106`) |
| Verified desktop apps | Ordinary operator cards | Daemon `operator_app` bind stamp in `Stamp::from_bind` |
| Local `direct` callers | Requester of `consent` cards, labelled "an unverified local process"; ordinary operator cards only with the development feature | `allowed_kind`, label, and `dev-local-operator` in `Stamp::from_bind` |

## Known gaps

An operation admitted on a `direct` route proves only that the caller runs as the
operator's user. With `dev-local-operator`, any local program, including an agent's shell, can approve
ordinary consent and vault-approval cards without the phone, including a card it filed itself.
Separate runtime user accounts or a caller program check would close that
self-approval gap. The development opening is not a guarantee of human approval.

- **Card answers.** The default-off `dev-local-operator` Cargo feature admits daemon-stamped
  `direct` binds to ordinary operator cards and vault approvals. This deliberately accepts the
  self-approval gap because, during development, no caller check may block an app
  or module being built. It is not a release guarantee: omit the feature
  from public release builds. The feature-off answer tests prove local operator
  authority is removed. With the switch enabled, vault approvals still require
  the phone's client feature and an unsigned envelope bound to the all-zero
  development device; config plans remain phone-only.
- **`permissions.revoke`.** The [permissions/v1](contracts/permissions-v1.md)
  contract admits revoke from `direct`, both on providers and on cingulate. The
  same caveat applies: any local process can revoke. The worst case is a local
  process revoking a grant, which only narrows authority. The aggregator's
  admission is in `Handler::permissions` (`crates/ck-cingulate/src/permissions.rs`).
  Its `direct` list admission has the same lack of proof that a person acted.
