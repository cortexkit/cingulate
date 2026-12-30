#![forbid(unsafe_code)]

//! SQLite consent card persistence. Identity authorization and notifications
//! belong to the caller; mutations return events only after their commit.

use std::{
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{
    CardSignatures, ConsentRequest, FlowInstallSecrets, GrantSignature, Refusal,
};
use cortexkit_lease::LeaseError;
use cortexkit_store::{
    causes, open_sqlite, sqlite_error_cause, sqlite_error_is_damaged, sqlite_error_is_storage_full,
    Migration, SqliteStore, StoreError,
};
pub use cortexkit_store_types::{sqlite_store_path, Isolation, StorageBackend, StorageDescriptor};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

mod access;
mod app_features;
mod card_picks;
mod card_settled;
mod card_size;
mod config_plan;
mod device_names;
mod everyday;
mod grant_cards;
mod grant_outbox;
mod grant_revoke;
mod history;
mod open_cards;
mod option_grants;
mod recovery_transfer;
pub use card_settled::{
    CardSettled, CardSettledCounts, CARD_SETTLED_PENDING_CAP, CARD_SETTLED_READERS,
};
pub use recovery_transfer::{
    RecoveryTransferRoute, StoredAnswer as StoredRecoveryTransferAnswer, TransferChoice,
};
mod numbers;
pub use numbers::NumberFloor;
mod person_notice;
mod unreadable;
pub use unreadable::report_unreadable;
mod went_back;
pub use went_back::{WentBackMark, WentBackNotice, WentBackState};
mod principal;
pub use principal::{
    card_requester_name, requester_name, PREFRONTAL_MODULE, PREFRONTAL_PRINCIPAL, REQUESTER_NAMES,
};
#[cfg(test)]
mod growth_tests;
#[cfg(test)]
#[path = "../tests/support/previous_transfer_schema.rs"]
mod previous_transfer_schema;
mod record;
pub mod restore;
#[cfg(test)]
mod storage_full_tests;
#[cfg(test)]
mod test_support;
pub use access::{
    AccessAnswer, AccessAnswerSurface, AccessIdentity, AccessMutation, AccessPage, AccessRecord,
    AnswerAttempt, Notice, ScopeIdentity, QUICK_SESSION,
};
pub use app_features::{AppFeatures, AppKind, APP_SEEN_MS, MAX_FEATURE_CHARS};
pub use card_picks::{
    option_requires_presence, CardAnswerRefusal, CardPicksAnswer, PersonCheck, PresenceProof,
};
pub use card_size::MAX_SERVED_CARD_BYTES;
pub use config_plan::{ConfigPlanAnswer, ConfigPlanAnswerRoute};
pub use device_names::DeviceName;
pub use grant_outbox::{GrantOutboxResult, PendingGrant, RecordPublish};
pub use grant_revoke::{
    Confirmation, FleetRecordRef, FleetRevoke, FleetRevokeCompletion, FleetRevokeRow, FleetScope,
    FleetStatusTarget, GrantRevoke, PendingRevoke, RevokeCheck, RevokeConfirmation,
    UnconfirmedRevoke,
};
pub use history::given::HistoryDenial;
pub use history::{
    HistoryDevice, HistoryEntry, HistoryFilter, HistoryNames, HistoryPage, HistoryPermission,
    HistoryPerson, HistoryPosition, PermissionReport,
};
pub use open_cards::{OpenCard, MAX_OPEN_CARDS};
use person_notice::{enqueue_person_notice, refresh_person_notice};
pub use record::{
    ElicitationRecord, FlowGrantContainer, OptionGrantContainer, State, Subject, ACCESS_ADDED,
    LATE_ANSWER_PURPOSE, OPERATOR_DECISION,
};

pub const RETENTION_MS: i64 = 86_400_000;
/// How many earlier cards a settings card names. Changes are collected for a while
/// before each filing, so more than a few in one evening are unusual.
const MAX_REPLACED: usize = 16;
/// How long the notices of a closed card or permission request stay, and the
/// empty row of a settled card that its requester never acknowledged.
pub const CLOSED_RETENTION_MS: i64 = 30 * RETENTION_MS;

/// Answer provenance supplied by the caller's trusted route stamp, not the body.
#[derive(Debug, Default, Clone, Copy)]
pub struct AnswerProvenance<'a> {
    pub device: Option<&'a str>,
    pub surface: Option<&'a str>,
}
pub const MIGRATION_NAMESPACE: &str = "cingulate";
/// How many change-log rows the store keeps for consent.watch_pending. A watch
/// cursor older than the retained rows cannot be replayed and gets a reread.
pub const CHANGE_LOG_ROWS: i64 = 4096;
pub const MIGRATIONS: [Migration; 46] = [
    Migration {
        version: 1,
        statements: include_str!("../migrations/001_elicitation.sql"),
    },
    Migration {
        version: 2,
        statements: include_str!("../migrations/002_id_seq.sql"),
    },
    Migration {
        version: 3,
        statements: include_str!("../migrations/003_pending_revision.sql"),
    },
    Migration {
        version: 4,
        statements: include_str!("../migrations/004_access_asks.sql"),
    },
    Migration {
        version: 5,
        statements: include_str!("../migrations/005_shared_notice_outbox.sql"),
    },
    Migration {
        version: 6,
        statements: include_str!("../migrations/006_optional_expiry.sql"),
    },
    Migration {
        version: 7,
        statements: include_str!("../migrations/007_change_log.sql"),
    },
    Migration {
        version: 8,
        statements: include_str!("../migrations/008_rich_ui_approval.sql"),
    },
    Migration {
        version: 9,
        statements: include_str!("../migrations/009_secret_use.sql"),
    },
    Migration {
        version: 10,
        statements: include_str!("../migrations/010_retire_rich_ui_approval.sql"),
    },
    Migration {
        version: 11,
        statements: include_str!("../migrations/011_manifest_binding.sql"),
    },
    Migration {
        version: 12,
        statements: include_str!("../migrations/012_config_plan.sql"),
    },
    Migration {
        version: 13,
        statements: include_str!("../migrations/013_sealed_text.sql"),
    },
    Migration {
        version: 14,
        statements: include_str!("../migrations/014_config_plan_visibility.sql"),
    },
    Migration {
        version: 15,
        statements: include_str!("../migrations/015_card_settled_outbox.sql"),
    },
    Migration {
        version: 16,
        statements: include_str!("../migrations/016_prefrontal_reader.sql"),
    },
    Migration {
        version: 17,
        statements: include_str!("../migrations/017_broker_action.sql"),
    },
    Migration {
        version: 18,
        statements: include_str!("../migrations/018_sandbox_escape.sql"),
    },
    Migration {
        version: 19,
        statements: include_str!("../migrations/019_vault_access.sql"),
    },
    Migration {
        version: 20,
        statements: include_str!("../migrations/020_vault_recovery_passkey.sql"),
    },
    Migration {
        version: 21,
        statements: include_str!("../migrations/021_grant_revokes.sql"),
    },
    Migration {
        version: 22,
        statements: include_str!("../migrations/022_grant_cards.sql"),
    },
    Migration {
        version: 23,
        statements: include_str!("../migrations/023_grant_publishing.sql"),
    },
    Migration {
        version: 24,
        statements: include_str!("../migrations/024_fleet_revoke_rows.sql"),
    },
    Migration {
        version: 25,
        statements: include_str!("../migrations/025_fleet_revoke_completion.sql"),
    },
    Migration {
        version: 26,
        statements: include_str!("../migrations/026_grant_card_groups.sql"),
    },
    Migration {
        version: 27,
        statements: include_str!("../migrations/027_flow_entry_statements.sql"),
    },
    Migration {
        version: 28,
        statements: include_str!("../migrations/028_transient_preview.sql"),
    },
    Migration {
        version: 29,
        statements: include_str!("../migrations/029_grant_card_secrets.sql"),
    },
    Migration {
        version: 30,
        statements: include_str!("../migrations/030_flow_install_grants.sql"),
    },
    Migration {
        version: 31,
        statements: include_str!("../migrations/031_secret_use_envelope.sql"),
    },
    Migration {
        version: 32,
        statements: include_str!("../migrations/032_grant_card_variants.sql"),
    },
    Migration {
        version: 33,
        statements: include_str!("../migrations/033_grant_revoke_check.sql"),
    },
    Migration {
        version: 34,
        statements: include_str!("../migrations/034_flow_install_fleet_statements.sql"),
    },
    Migration {
        version: 35,
        statements: include_str!("../migrations/035_fleet_revoke_error.sql"),
    },
    Migration {
        version: 36,
        statements: include_str!("../migrations/036_grant_revoke_renewal.sql"),
    },
    Migration {
        version: 37,
        statements: include_str!("../migrations/037_long_running_store.sql"),
    },
    Migration {
        version: 38,
        statements: include_str!("../migrations/038_answer_history.sql"),
    },
    Migration {
        version: 39,
        statements: include_str!("../migrations/039_option_grants.sql"),
    },
    Migration {
        version: 40,
        statements: include_str!("../migrations/040_device_names.sql"),
    },
    Migration {
        version: 41,
        statements: include_str!("../migrations/041_forget_requests.sql"),
    },
    Migration {
        version: 42,
        statements: include_str!("../migrations/042_app_features.sql"),
    },
    Migration {
        version: 43,
        statements: include_str!("../migrations/043_history_agents.sql"),
    },
    Migration {
        version: 44,
        statements: include_str!("../migrations/044_answers.sql"),
    },
    Migration {
        version: 45,
        statements: include_str!("../migrations/045_went_back.sql"),
    },
    Migration {
        version: 46,
        statements: include_str!("../migrations/046_recovery_transfer.sql"),
    },
];

/// Whether a program that knows the steps up to `known` can use a store that a newer
/// one has prepared. That one says in the store which step a program has to know.
pub fn can_use_newer(conn: &Connection, known: u32) -> bool {
    conn.query_row("SELECT step FROM store_floor", [], |row| {
        row.get::<_, u32>(0)
    })
    .is_ok_and(|needed| needed <= known)
}

#[derive(Debug)]
pub enum Error {
    Store(StoreError),
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
    Random(getrandom::Error),
    Refused(Refusal),
    /// The store has a newer schema than this version knows.
    Newer {
        stored: u32,
        known: u32,
    },
}

/// Why the store can't be used, as far as it makes a difference for a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreTrouble {
    InUse,
    Full,
    Damaged,
    Newer,
    /// The file belongs to another module.
    Foreign,
    /// Anything else, such as a folder that isn't there or can't be written.
    Unavailable,
}

impl StoreTrouble {
    pub fn code(self) -> &'static str {
        match self {
            Self::InUse => "in_use",
            Self::Full => "disk_full",
            Self::Damaged => "damaged",
            Self::Newer => "newer_than_program",
            Self::Foreign => "other_owner",
            Self::Unavailable => "unavailable",
        }
    }

    /// Whether trying again can help without anybody repairing the store.
    pub fn may_pass(self) -> bool {
        matches!(self, Self::InUse | Self::Full | Self::Unavailable)
    }
}

impl Error {
    /// Another process owns the store, for example one that is being replaced.
    pub fn is_lease_held(&self) -> bool {
        matches!(
            self,
            Self::Store(StoreError::Lease(LeaseError::Held { .. }))
        )
    }

    pub fn trouble(&self) -> StoreTrouble {
        use rusqlite::ErrorCode;
        use std::io::ErrorKind;
        match self {
            Self::Newer { .. } => StoreTrouble::Newer,
            Self::Store(error) if error.is_storage_full() => StoreTrouble::Full,
            Self::Store(error) if error.is_damaged() => StoreTrouble::Damaged,
            Self::Store(StoreError::Lease(LeaseError::Held { .. })) => StoreTrouble::InUse,
            Self::Store(StoreError::OwnershipMismatch { .. }) => StoreTrouble::Foreign,
            Self::Store(StoreError::Io(error) | StoreError::Lease(LeaseError::Io(error)))
                if matches!(
                    error.kind(),
                    ErrorKind::StorageFull | ErrorKind::QuotaExceeded
                ) =>
            {
                StoreTrouble::Full
            }
            Self::Sqlite(error) => {
                if sqlite_error_is_storage_full(error) {
                    StoreTrouble::Full
                } else if sqlite_error_is_damaged(error) {
                    StoreTrouble::Damaged
                } else if matches!(
                    error.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                ) {
                    StoreTrouble::InUse
                } else {
                    StoreTrouble::Unavailable
                }
            }
            _ => StoreTrouble::Unavailable,
        }
    }

    /// What an app gets to say about this error: a cause from the list that the shared
    /// library has for the databases of all modules. `module_id` says whose database it is.
    pub fn cause(&self, module_id: &str) -> cortexkit_causes::Cause {
        match self {
            Self::Newer { .. } => causes::database_newer(module_id),
            Self::Store(error) => error.cause(module_id),
            Self::Sqlite(error) => sqlite_error_cause(error, module_id),
            // What was read can't be used, or the system gives no random numbers.
            _ => StoreError::Backend(self.to_string()).cause(module_id),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Refused(refusal) => refusal.code,
            _ => "elicitation_store_error",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            Self::Sqlite(e) => e.fmt(f),
            Self::Json(e) => e.fmt(f),
            Self::Random(e) => write!(f, "could not generate a revoke ID: {e}"),
            Self::Refused(e) => e.fmt(f),
            Self::Newer { stored, known } => write!(
                f,
                "cingulate store version {stored} is ahead of this binary's migration {known}"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}
impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

type Result<T> = std::result::Result<T, Error>;

fn refuse(code: &'static str, message: &str) -> Error {
    Error::Refused(Refusal::new(code, message))
}

/// Supplied only after the module authorizes its daemon route stamp and resolves
/// the subject. A request body must never construct these identity fields.
#[derive(Debug, Clone)]
pub struct RequestIdentity {
    /// The module's JSON encoding of `[principal, bind_session]`.
    pub owner: String,
    pub requester: String,
    pub subject: Subject,
    /// A resolver-provided name, as distinct from a raw-id fallback. Only a
    /// successful resolution may replace a pending card's existing label.
    pub resolved_name: Option<String>,
    /// The agent session the daemon stamped on the requester's route, if any.
    /// A late answer on a detached card is addressed to this session.
    pub asker: Option<ScopeIdentity>,
    /// The requesting worker's daemon-stamped parent, never a body-supplied session.
    pub head: Option<ScopeIdentity>,
    pub quick_session: bool,
    /// The project of the session that asks, as the daemon stamped it.
    pub project_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateResult {
    pub record: ElicitationRecord,
    /// False means an in-place refresh: wake waiters, but send no delivery.
    pub created: bool,
    /// Committed retractions, to send in this order before a new delivery.
    pub settlements: Vec<ElicitationRecord>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AnswerOutcome {
    NotFound,
    Answered(ElicitationRecord),
    AlreadyAnswered(ElicitationRecord),
    Conflict(ElicitationRecord),
    CardRefused {
        record: ElicitationRecord,
        refusal: CardAnswerRefusal,
    },
    RoundChanged {
        current_round: u64,
    },
    StatementReused,
}

#[derive(Debug, Clone)]
pub struct Mutation<T> {
    pub value: T,
    /// Every entry represents one newly committed answer-log row. Send one
    /// retraction and wake waiters per entry, after this method returns.
    pub settlements: Vec<ElicitationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Feed {
    pub records: Vec<Value>,
    pub cursor: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<i64>,
}

// Reserve space for the result envelope, cursors and pending-list continuation.
// Record bytes include each array separator; the complete reply stays below 3 MiB.
pub const PAGE_RECORD_BYTES: usize = 3 * 1024 * 1024 - 512;

/// Large package source bodies are read through get, not repeated in card feeds.
pub fn omit_package_bodies(value: &mut Value) {
    if let Some(package) = value.get_mut("package").and_then(Value::as_object_mut) {
        package.remove("script");
        package.remove("manifest_json");
    }
}

/// Owns the shared store's SQLite connection and lifetime single-writer lease.
///
/// The module authorizes and validates each op before calling these methods.
/// Before serving get/feed/pending/answer/withdraw/await reads it calls `sweep`
/// and delivers its committed retractions. Request deliberately does NOT sweep
/// unrelated cards; a refused request must have no expiry side effects.
pub struct ConsentStore {
    db: SqliteStore,
    change_log_rows: i64,
    uptime_clock: UptimeClock,
    revoke_id_source: RevokeIdSource,
    everyday: everyday::Setting,
}

pub type UptimeClock = Arc<dyn Fn() -> std::time::Duration + Send + Sync>;

/// Supplies a fresh 64-bit suffix for each newly queued revoke ID.
pub type RevokeIdSource = Arc<dyn Fn() -> Result<u64> + Send + Sync>;

/// One card that changed after a watch position: its id and the version of its
/// latest change. Earlier changes to the same card are folded into this one,
/// because a watch item always carries the card's current projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Whether the card is secret-bearing: a vault secret-use card or a flow
    /// install that carries secrets (`ConsentRequest::is_secret_card`). Kept
    /// after payload pruning, because a watch that may not see secret cards must
    /// not see their ids either, not even as a removal.
    pub secret_use: bool,
    /// Config-plan feature visibility, retained after payload pruning.
    pub config_plan: bool,
    /// Sandbox-escape renderer visibility, retained after payload pruning.
    pub sandbox_escape: bool,
    pub vault_access: bool,
    pub vault_recovery_passkey: bool,
    pub vault_recovery_transfer: bool,
    pub grant_card: bool,
    /// Version 2 grant-card visibility, retained after payload pruning.
    pub grant_card_groups: bool,
    pub grant_card_secrets: bool,
    pub grant_card_alternatives: bool,
    pub grant_card_batch: bool,
    /// Saved-key and connection reader requirement, retained after payload pruning.
    pub flow_entry_statements: bool,
    pub flow_install_fleet_statements: bool,
    /// Temporary-preview reader requirement, retained after payload pruning.
    pub transient_preview: bool,
    /// Automation install grant-entry reader requirement, retained after
    /// payload pruning.
    pub flow_install_grants: bool,
    /// Fleet-statement reader requirement, retained after payload pruning.
    pub secret_use_envelope: bool,
    pub version: i64,
    pub elicitation_id: String,
}

/// The change log as one consistent read, for consent.watch_pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangePage {
    /// Names this store file, so a cursor from another store is recognized.
    pub instance: String,
    /// The newest version written. Versions rise but have gaps, so the
    /// distance between two of them says nothing about the number of changes.
    pub head: i64,
    /// Versions at or below this were compacted away. A cursor below it cannot
    /// be replayed in full.
    pub pruned_through: i64,
    /// Whether the requested version is in the log, or is `pruned_through`. The
    /// log of a restored store lacks the versions from after its backup, and a
    /// reader that has seen one of them must not continue from it.
    pub known: bool,
    /// How many distinct cards changed after the requested version.
    pub backlog: i64,
    /// Up to the requested number of those cards, oldest latest change first.
    pub changes: Vec<Change>,
}

pub struct ExecutionPage {
    pub records: Vec<ElicitationRecord>,
    pub after: Option<String>,
}

impl fmt::Debug for ConsentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentStore")
            .field("epoch", &self.db.epoch())
            .finish_non_exhaustive()
    }
}

/// Use the supervisor's descriptor as-is. Only an absent descriptor selects the
/// conventional fallback; an invalid or unsupported descriptor never falls back.
pub fn storage_descriptor(
    descriptor: Option<&StorageDescriptor>,
    data_home: &str,
) -> StorageDescriptor {
    descriptor.cloned().unwrap_or_else(|| StorageDescriptor {
        module_id: "cingulate".into(),
        storage_namespace: "main".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: sqlite_store_path(data_home, "ck-cingulate"),
        },
    })
}

impl ConsentStore {
    /// Open exactly the descriptor path, with the shared store's WAL pragmas and
    /// lease. Settle downtime expiries before returning. The caller must await
    /// delivery of the returned retractions before marking the module ready.
    pub fn open(
        descriptor: &StorageDescriptor,
        now_ms: i64,
    ) -> Result<(Self, Vec<ElicitationRecord>)> {
        Self::open_with_number_floor(descriptor, now_ms, numbers::wall_clock())
    }

    /// Open with a floor other than the wall clock. Tests and sample generators
    /// use 0 to get small, reproducible ids and positions.
    pub fn open_with_number_floor(
        descriptor: &StorageDescriptor,
        now_ms: i64,
        number_floor: NumberFloor,
    ) -> Result<(Self, Vec<ElicitationRecord>)> {
        let store = Self::prepare(open_sqlite(descriptor)?, number_floor)?;
        let settlements = store.sweep(now_ms)?;
        store.backfill_person_notices()?;
        Ok((store, settlements))
    }

    fn prepare(db: SqliteStore, number_floor: NumberFloor) -> Result<Self> {
        let rewritten = Arc::new(AtomicU64::new(0));
        let count = rewritten.clone();
        // cortexkit-store migrations are SQL-only. Migration-only SQL functions
        // bridge typed code into the transactions of migrations 14 and 38.
        db.with_conn(|conn| {
            // Whatever is deleted from now on, by a migration too, is also overwritten in the file.
            conn.pragma_update(None, "secure_delete", true)?;
            conn.create_scalar_function(
                "cingulate_migration14_normalize_audit",
                1,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8
                    | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
                move |context| {
                    let raw = context.get::<String>(0)?;
                    let clean = access::normalize_audit(&raw)
                        .map_err(|error| rusqlite::Error::UserFunctionError(Box::new(error)))?;
                    count.fetch_add(1, Ordering::Relaxed);
                    Ok(clean)
                },
            )?;
            history::register_migration(conn)
        })?;
        let outcome = db.migrate(MIGRATION_NAMESPACE, &MIGRATIONS)?;
        db.with_conn(|conn| {
            conn.remove_function("cingulate_migration14_normalize_audit", 1)?;
            history::unregister_migration(conn)
        })?;
        if outcome.applied > 0 {
            tracing::info!(
                records = rewritten.load(Ordering::Relaxed),
                "normalized stored permission audit records"
            );
        }
        if outcome.store_ahead() {
            if !db.with_conn(|conn| Ok(can_use_newer(conn, outcome.chain_max)))? {
                return Err(Error::Newer {
                    stored: outcome.recorded,
                    known: outcome.chain_max,
                });
            }
            tracing::info!(
                stored = outcome.recorded,
                known = outcome.chain_max,
                "a newer version prepared this database, and this version can use it"
            );
        }
        db.with_conn(|conn| numbers::register(conn, number_floor))?;
        let store = Self {
            db,
            change_log_rows: CHANGE_LOG_ROWS,
            uptime_clock: Arc::new(subc_uptime::suspend_inclusive_now),
            revoke_id_source: Arc::new(grant_revoke::random_id_suffix),
            everyday: everyday::Setting::default(),
        };
        if outcome.applied > 0 {
            store.empty_write_ahead_log();
        }
        Ok(store)
    }

    /// Write to the store without changing anything. After a failure this tells
    /// whether writing works again when nothing else has to be written.
    pub fn check_writable(&self) -> Result<()> {
        self.transaction(|tx| {
            tx.execute(
                "UPDATE cingulate_id_seq SET value=value WHERE singleton=1",
                [],
            )?;
            Ok(())
        })
    }

    /// Change how many change-log rows each sweep keeps. Tests use a small
    /// value to make a watch cursor stale without writing thousands of rows.
    pub fn set_change_log_rows(&mut self, rows: i64) {
        self.change_log_rows = rows.max(0);
    }

    pub fn set_uptime_clock(&mut self, clock: UptimeClock) {
        self.uptime_clock = clock;
    }

    /// Use a deterministic revoke ID source in tests and sample generators.
    pub fn set_revoke_id_source(&mut self, source: RevokeIdSource) {
        self.revoke_id_source = source;
    }

    fn answer_uptime_ms(&self) -> u64 {
        (self.uptime_clock)().as_millis().min(u64::MAX as u128) as u64
    }

    /// Sample only after validating a first answer, while the write is still atomic.
    fn commit_answer(
        &self,
        tx: &Transaction<'_>,
        record: &mut ElicitationRecord,
        choice: &str,
        now_ms: i64,
        program_computer: Option<&str>,
    ) -> Result<()> {
        record.answered_uptime_ms = Some(self.answer_uptime_ms());
        terminal(
            tx,
            record,
            State::Answered,
            Some(choice.to_owned()),
            now_ms,
            now_ms,
        )?;
        history::record_card(tx, record, program_computer)
    }

    /// Rows this connection has written since it opened, counting trigger
    /// writes. The module compares it after each store use to wake watches
    /// only when something was written.
    pub fn write_count(&self) -> u64 {
        self.db
            .with_conn(|conn| Ok(conn.total_changes()))
            .unwrap_or_default()
    }

    /// Read the change log after `version` in one snapshot: the log's identity
    /// and bounds, the number of changed cards, and the first `limit` of them
    /// ordered by their latest change.
    pub fn changes_after(&self, version: i64, limit: usize) -> Result<ChangePage> {
        self.read(|conn| {
            let tx = conn.unchecked_transaction()?;
            let (instance, pruned_through): (String, i64) = tx.query_row(
                "SELECT instance,pruned_through FROM cingulate_change_log WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let head: i64 = tx.query_row(
                "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='cingulate_changes'),0)",
                [],
                |row| row.get(0),
            )?;
            let known = version == pruned_through
                || tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM cingulate_changes WHERE version=?1)",
                    [version],
                    |row| row.get(0),
                )?;
            let backlog: i64 = tx.query_row(
                "SELECT COUNT(DISTINCT elicitation_id) FROM cingulate_changes WHERE version>?1",
                [version],
                |row| row.get(0),
            )?;
            let mut stmt = tx.prepare(
                "SELECT MAX(version) AS version,elicitation_id,\
                 MAX(secret_use) AS secret_use,\
                 MAX(config_plan) AS config_plan,\
                 MAX(sandbox_escape) AS sandbox_escape,\
                 MAX(vault_access) AS vault_access,\
                 MAX(vault_recovery_passkey) AS vault_recovery_passkey,\
                 MAX(vault_recovery_transfer) AS vault_recovery_transfer,\
                 MAX(grant_card) AS grant_card,\
                 MAX(grant_card_groups) AS grant_card_groups,\
                 MAX(grant_card_secrets) AS grant_card_secrets,\
                 MAX(grant_card_alternatives) AS grant_card_alternatives,\
                 MAX(grant_card_batch) AS grant_card_batch,\
                 MAX(flow_entry_statements) AS flow_entry_statements,\
                 MAX(flow_install_fleet_statements) AS flow_install_fleet_statements,\
                 MAX(flow_install_grants) AS flow_install_grants,\
                 MAX(secret_use_envelope) AS secret_use_envelope,\
                 MAX(transient_preview) AS transient_preview \
                 FROM cingulate_changes WHERE version>?1 \
                 GROUP BY elicitation_id ORDER BY 1 LIMIT ?2",
            )?;
            let changes = stmt
                .query_map(params![version, limit as i64], |row| {
                    Ok(Change {
                        version: row.get("version")?,
                        elicitation_id: row.get("elicitation_id")?,
                        secret_use: row.get("secret_use")?,
                        config_plan: row.get("config_plan")?,
                        sandbox_escape: row.get("sandbox_escape")?,
                        vault_access: row.get("vault_access")?,
                        vault_recovery_passkey: row.get("vault_recovery_passkey")?,
                        vault_recovery_transfer: row.get("vault_recovery_transfer")?,
                        grant_card: row.get("grant_card")?,
                        grant_card_groups: row.get("grant_card_groups")?,
                        grant_card_secrets: row.get("grant_card_secrets")?,
                        grant_card_alternatives: row.get("grant_card_alternatives")?,
                        grant_card_batch: row.get("grant_card_batch")?,
                        flow_entry_statements: row.get("flow_entry_statements")?,
                        flow_install_fleet_statements: row.get("flow_install_fleet_statements")?,
                        flow_install_grants: row.get("flow_install_grants")?,
                        secret_use_envelope: row.get("secret_use_envelope")?,
                        transient_preview: row.get("transient_preview")?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);
            tx.commit()?;
            Ok(ChangePage {
                instance,
                head,
                pruned_through,
                known,
                backlog,
                changes,
            })
        })
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.db.with_conn(|conn| Ok(f(conn)))?
    }

    #[cfg(feature = "test-seams")]
    pub fn limit_database_pages(&self) -> Result<()> {
        // SQLite clamps this limit to the file's current size and reports
        // SQLITE_FULL when the store needs any more pages.
        self.read(|conn| Ok(conn.pragma_update(None, "max_page_count", 1)?))
    }

    fn transaction<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        self.read(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let versions = numbers::Versions::read(&tx)?;
            // First, so that nothing is answered under a setting that has changed.
            let followed = self.everyday.follow(&tx)?;
            let value = f(&tx)?;
            versions.raise(&tx)?;
            tx.commit()?;
            self.everyday.followed(followed);
            Ok(value)
        })
    }

    pub fn sandbox_escape_id(&self, owner: &str, call_key: &str) -> Result<Option<String>> {
        self.read(|conn| {
            Ok(conn.query_row(
                "SELECT elicitation_id FROM sandbox_escape_requests WHERE owner=?1 AND call_key=?2",
                params![owner, call_key],
                |row| row.get(0),
            ).optional()?)
        })
    }

    /// Insert or refresh one already-accepted request. A due dedup match is
    /// expired, and changed content withdraws the old card (some
    /// texts change in place, see `same_content`);
    /// replacement and id minting share that settlement's transaction and roll
    /// back together.
    pub fn create(
        &self,
        identity: &RequestIdentity,
        mut request: ConsentRequest,
        now_ms: i64,
    ) -> Result<CreateResult> {
        // Transient schemas are never part of storage or dedup identity, even
        // when a caller constructed the already-validated request directly.
        request.requested_schema = None;
        let grant = request
            .grant
            .as_ref()
            .map(|body| body.payloads())
            .transpose()
            .map_err(Error::Refused)?;
        let grant_card_groups = grant.iter().flatten().any(|p| p.requires_groups_feature());
        let grant_card_secrets = grant.iter().flatten().any(|p| p.requires_secrets_feature());
        let secret_use_envelope = request
            .secret_use
            .as_ref()
            .map(|body| body.fleet_member_id())
            .transpose()
            .map_err(Error::Refused)?
            .is_some_and(|machine_id| machine_id.is_some());
        self.transaction(|tx| {
            let flow_secrets = request.flow_install_secrets().map_err(Error::Refused)?;
            let mut dedup_key = request.dedup_key.clone();
            let statement_expiry = if let Some(body) = &request.vault_recovery_transfer {
                match recovery_transfer::filing(tx, identity, &request, body, now_ms)? {
                    recovery_transfer::Filing::Repeat(record) => return Ok(CreateResult {
                        record: *record, created: false, settlements: vec![],
                    }),
                    recovery_transfer::Filing::Deadline(end) => Some(end),
                }
            } else if let Some(body) = &request.vault_access {
                let (expiry, digest) = body.deadline_and_digest().map_err(Error::Refused)?;
                // Use the ordinary owner-scoped pending match, but never let a
                // caller choose the key or refresh the vault's absolute expiry.
                dedup_key = Some(format!("vault_access:{digest}"));
                Some(expiry)
            } else if let Some(body) = &request.vault_recovery_passkey {
                let (expiry, digest) = body.deadline_and_digest().map_err(Error::Refused)?;
                dedup_key = Some(format!("vault_recovery_passkey:{digest}"));
                Some(expiry)
            } else if let Some(body) = &flow_secrets {
                Some(body.expires_at_ms().map_err(Error::Refused)?)
            } else {
                request
                    .secret_use
                    .as_ref()
                    .map(|body| body.expires_at_ms())
                    .transpose()
                    .map_err(Error::Refused)?
            };
            let filed_expiry = request
                .sandbox_escape
                .as_ref()
                .map(|body| body.expires_in_ms)
                .or(request.expires_in_ms)
                .map(|ttl| now_ms.saturating_add(ttl));
            let deadline = if let Some(body) = &request.grant {
                Some(body.deadline(now_ms, request.expires_in_ms).map_err(Error::Refused)?)
            } else if flow_secrets.is_some() {
                statement_expiry.map(|expiry| filed_expiry.map_or(expiry, |filed| filed.min(expiry)))
            } else {
                statement_expiry.or(filed_expiry)
            };
            // Grant entries bound the card by their delivery deadline, as a
            // grant card's record does. Statement-derived and omitted expiries
            // are clamped to it; a filed expiry past it refuses.
            let delivery = match &flow_secrets {
                Some(body) => body.grant_delivery(now_ms, request.expires_in_ms),
                None => request.option_grants_delivery(now_ms, request.expires_in_ms),
            }
            .map_err(Error::Refused)?;
            let deadline = earliest(deadline, delivery);
            if statement_expiry.is_some_and(|expiry| expiry <= now_ms) {
                return Err(refuse(
                    "elicitation_expired",
                    match request.kind.as_str() {
                        "vault_access" => "vault_access.expires_at_ms has passed",
                        "vault_recovery_passkey" => "vault_recovery_passkey.expires_at_ms has passed",
                        "vault_recovery_transfer" => "vault_recovery_transfer.expires_at_ms has passed",
                        _ => "secret use request has expired",
                    },
                ));
            }
            if let Some(body) = &request.secret_use {
                for item in &body.items {
                    let existing: Option<String> = tx
                        .query_row(
                            "SELECT elicitation_id FROM secret_use_requests WHERE request_id=?1",
                            [&item.request_id],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if let Some(id) = existing {
                        if let Some(mut old) = load(tx, &id)? {
                            if check_owner(tx, &identity.owner, &id).is_ok()
                                && old.request.secret_use.as_ref() == Some(body)
                            {
                                if old.state == State::Withdrawn {
                                    // The filer took it back, not the person, so asking
                                    // again needs a new card.
                                    tx.execute(
                                        "DELETE FROM secret_use_requests WHERE elicitation_id=?1",
                                        [&id],
                                    )?;
                                    continue;
                                }
                                if old.state == State::Pending && old.detached {
                                    // A new call waits for the card, see the refresh below.
                                    old.detached = false;
                                    save(tx, &old)?;
                                }
                                return Ok(CreateResult {
                                    record: old,
                                    created: false,
                                    settlements: vec![],
                                });
                            }
                        }
                        return Err(refuse(
                            "elicitation_request_conflict",
                            "secret request id is already used",
                        ));
                    }
                }
            }
            if request.vault_recovery_transfer.is_none() {
                recovery_transfer::guard_key(tx, &identity.owner, dedup_key.as_deref())?;
            }
            let matched: Option<String> = match &dedup_key {
                Some(key) => tx
                    .query_row(
                        "SELECT elicitation_id FROM elicitation_records \
                     WHERE owner=?1 AND dedup_key=?2 AND state='pending'",
                        params![identity.owner, key],
                        |row| row.get(0),
                    )
                    .optional()?,
                None => None,
            };
            let left_behind = match (&matched, &dedup_key) {
                (None, Some(key)) => left_behind(tx, identity, key, &request, now_ms)?,
                _ => None,
            };
            let mut settlements = Vec::new();
            let mut replaces = Vec::new();
            let matched = match matched {
                Some(id) => {
                    let old = load(tx, &id)?;
                    if old.is_none() {
                        // This filing can't be compared with it, so it takes its place.
                        unreadable::settle(tx, &id, State::Withdrawn, now_ms)?;
                    }
                    old
                }
                None => left_behind,
            };
            if let Some(mut old) = matched {
                if old.expires_at_ms.is_some_and(|expiry| expiry <= now_ms) {
                    expire(tx, &mut old, now_ms)?;
                    settlements.push(old);
                } else if same_content(&old, &request, &identity.subject) {
                    // Somebody may be signing the permissions that are on their
                    // screen, so those stay, and with them their deadline.
                    request.keep_permissions_of(&old.request);
                    // Keep the first authors, answer words and decline code.
                    // A later filing can only fill in fields the card lacks.
                    if old.request.changed_by.is_some() {
                        request.changed_by = old.request.changed_by;
                    }
                    if old.request.answer_words.is_some() {
                        request.answer_words = old.request.answer_words;
                    }
                    if old.request.decline_does.is_some() {
                        request.decline_does = old.request.decline_does;
                    }
                    let delivery = request
                        .option_grants_delivery(now_ms, None)
                        .map_err(Error::Refused)?;
                    old.request = request;
                    old.follow_everyday_check(self.everyday_check());
                    old.expires_at_ms = earliest(deadline, delivery);
                    // A card with a sign-in button can pass to the next agent that needs it.
                    let settings = old.request.kind == "config_plan";
                    if settings || old.subject.agent_id != identity.subject.agent_id {
                        old.subject = identity.subject.clone();
                    }
                    if let Some(name) = &identity.resolved_name {
                        old.subject.label = name.clone();
                    }
                    // Raising the same card again means the requester holds a
                    // new call for it, so the card is held again: clear the
                    // detach mark, or an answer delivered in that call would
                    // also be sent as a late-answer notice.
                    old.detached = false;
                    old.session_ended = false;
                    card_size::check_record(&old)?;
                    save(tx, &old)?;
                    refresh_person_notice(tx, &old)?;
                    return Ok(CreateResult {
                        record: old,
                        created: false,
                        settlements,
                    });
                } else {
                    terminal(tx, &mut old, State::Withdrawn, None, now_ms, now_ms)?;
                    if request.kind == "config_plan" {
                        replaces.push(old.elicitation_id.clone());
                        replaces.extend(old.replaces.iter().cloned());
                        replaces.truncate(MAX_REPLACED);
                    }
                    settlements.push(old);
                }
            }
            if let Some(record) =
                grant_cards::find_repeat(tx, identity, &request, now_ms, &mut settlements)?
            {
                return Ok(CreateResult {
                    record,
                    created: false,
                    settlements,
                });
            }
            // A repeated filing returned its open card above, also when one of
            // that card's permissions has ended since.
            grant_cards::refuse_ended_filing(&request, flow_secrets.as_ref(), now_ms)?;
            open_cards::check_room(tx, OPEN_CARDS_OF_OWNER, params![identity.owner, now_ms])?;
            let seq = numbers::next_id(tx)?;
            let mut subject = identity.subject.clone();
            if let Some(name) = &identity.resolved_name {
                subject.label = name.clone();
            }
            let mut record = ElicitationRecord {
                elicitation_id: format!("el_{seq}"),
                expires_at_ms: deadline,
                answer_seq: (request.kind == "config_plan").then_some(0),
                request,
                created_at_ms: now_ms,
                subject,
                requester: identity.requester.clone(),
                state: State::Pending,
                answered_at_ms: None,
                answered_uptime_ms: None,
                answered_device: None,
                answered_surface: None,
                selections: None,
                presence: None,
                secret_use_answer: None,
                include_worktrees: None,
                input_supplied: false,
                sealed_inputs: None,
                grant_container_b64url: None,
                grant_containers: None,
                batch_grant_containers: None,
                option_grant_containers: None,
                signed_option_label: false,
                grant_local_answer: None,
                recovery_transfer_answer: None,
                statement: None,
                signature_b64url: None,
                unverified: None,
                notice_round: 0,
                replaces,
                answered_choice_id: None,
                execution: None,
                execution_reason: None,
                withdrawn_reason: None,
                detached: false,
                session_ended: false,
                project_id: identity.project_id.clone(),
                late: false,
                asker: identity.asker.clone(),
                head: identity.head.clone(),
                quick_session: identity.quick_session,
                everyday_check: false,
                tap_signs: false,
            };
            record.follow_everyday_check(self.everyday_check());
            card_size::check_record(&record)?;
            // Columns for removed kinds keep their defaults in the schema.
            tx.execute(
                "INSERT INTO elicitation_records \
                  (elicitation_id,owner,dedup_key,record_json,state,expires_at_ms,secret_use,config_plan,sandbox_escape,vault_access,vault_recovery_passkey,grant_card,grant_card_groups,flow_entry_statements,transient_preview,grant_card_secrets,flow_install_grants,secret_use_envelope,grant_card_alternatives,grant_card_batch,flow_install_fleet_statements,option_grants,vault_recovery_transfer) \
                  VALUES (?1,?2,?3,?4,'pending',?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
                params![
                    record.elicitation_id,
                    identity.owner,
                    dedup_key,
                    serde_json::to_string(&record)?,
                    record.expires_at_ms,
                    record.request.is_secret_card(),
                    record.request.kind == "config_plan",
                    record.request.sandbox_escape.is_some(),
                    record.request.vault_access.is_some(),
                     record.request.vault_recovery_passkey.is_some(),
                     record.request.grant.is_some(),
                      grant_card_groups,
                      flow_secrets.as_ref().is_some_and(|body| body.requires_entry_statements),
                      record.request.preview_digest.is_some(),
                      grant_card_secrets,
                        flow_secrets.as_ref().is_some_and(|body| !body.grants.is_empty()),
                        secret_use_envelope,
                        record.request.grant.as_ref().is_some_and(|body| body.alternatives()),
                         record.request.grant.as_ref().is_some_and(|body| body.batch()),
                         flow_secrets.as_ref().is_some_and(|body| body.requires_fleet_statements),
                    record.request.has_option_grants(),
                    record.request.vault_recovery_transfer.is_some(),
                ],
            )?;
            if let Some(body) = &record.request.secret_use {
                for item in &body.items {
                    tx.execute(
                        "INSERT INTO secret_use_requests(request_id,elicitation_id) VALUES (?1,?2)",
                        params![item.request_id, record.elicitation_id],
                    )?;
                }
            }
            if let Some(body) = &record.request.sandbox_escape {
                tx.execute("INSERT INTO sandbox_escape_requests(owner,call_key,elicitation_id) VALUES (?1,?2,?3)",params![identity.owner,body.call_key,record.elicitation_id])?;
            }
            enqueue_person_notice(tx, &record, "escalated")?;
            Ok(CreateResult {
                record,
                created: true,
                settlements,
            })
        })
    }

    /// Prefer the open card. An earlier settings card can reopen after a newer
    /// one was withdrawn. With no open card, use the most recent filing.
    pub fn newest_under_key(&self, owner: &str, dedup_key: &str) -> Result<Option<String>> {
        self.read(|conn| {
            Ok(conn
                .query_row(
                    "SELECT elicitation_id FROM elicitation_records \
                     WHERE owner=?1 AND dedup_key=?2 \
                     ORDER BY (state='pending') DESC, CAST(substr(elicitation_id,4) AS INTEGER) DESC LIMIT 1",
                    params![owner, dedup_key],
                    |row| row.get(0),
                )
                .optional()?)
        })
    }

    /// The owner remains queryable for acknowledged and tombstoned rows, letting
    /// the caller distinguish a missing owner match from a no-longer-readable card.
    pub fn owner(&self, id: &str) -> Result<Option<String>> {
        self.read(|conn| {
            Ok(conn
                .query_row(
                    "SELECT owner FROM elicitation_records WHERE elicitation_id=?1",
                    [id],
                    |row| row.get(0),
                )
                .optional()?)
        })
    }

    /// Read a retained, unacknowledged card. Sweep first to settle due cards.
    pub fn get(&self, id: &str, now_ms: i64) -> Result<Option<ElicitationRecord>> {
        self.read(|conn| visible(conn, id, now_ms))
    }

    /// Read a retained phone card even after the requester acknowledges it.
    /// Requester `get` and `get_owned` reads still hide acknowledged records.
    pub fn get_phone(&self, id: &str, now_ms: i64) -> Result<Option<ElicitationRecord>> {
        self.read(|conn| load_for_apps(conn, id, now_ms))
    }

    pub fn get_owned(&self, owner: &str, id: &str, now_ms: i64) -> Result<ElicitationRecord> {
        self.read(|conn| owned(conn, owner, id, now_ms))
    }

    /// Load answer material for the owner's get/await reads.
    pub fn get_owned_inputs(
        &self,
        owner: &str,
        id: &str,
        now_ms: i64,
    ) -> Result<ElicitationRecord> {
        self.read(|conn| {
            let mut record = owned(conn, owner, id, now_ms)?;
            if record.input_supplied {
                let raw: Option<String> = conn.query_row(
                    "SELECT sealed_inputs_json FROM elicitation_answers WHERE elicitation_id=?1",
                    [id],
                    |row| row.get(0),
                )?;
                record.sealed_inputs = raw.map(|raw| serde_json::from_str(&raw)).transpose()?;
            }
            load_containers(conn, &mut record)?;
            Ok(record)
        })
    }

    pub fn release_inputs(&self, owner: &str, id: &str) -> Result<()> {
        self.transaction(|tx| {
            check_owner(tx, owner, id)?;
            release_inputs(tx, id)
        })
    }

    /// Return the durable polling counter that tracks pending-card changes.
    /// Triggers update it in the same transaction as each change.
    pub fn pending_revision(&self) -> Result<i64> {
        self.read(|conn| {
            Ok(conn.query_row(
                "SELECT value FROM cingulate_pending_revision WHERE singleton=1",
                [],
                |row| row.get(0),
            )?)
        })
    }

    /// Fetch only the cards with permissions to sign, for a pending-list name read.
    /// The caller resolves names without holding the store lock, then projects the
    /// list.
    pub fn pending_grants(&self, now_ms: i64) -> Result<Vec<ElicitationRecord>> {
        self.read(|conn| {
            readable(conn, "SELECT elicitation_id,record_json FROM elicitation_records \
                 WHERE state='pending' AND (grant_card=1 OR flow_install_grants=1 OR option_grants=1) \
                 AND expires_at_ms>?1", [now_ms])
        })
    }

    /// Fetch pending fleet-statement cards for their Connected Devices name
    /// read. The caller resolves names without holding the store lock.
    pub fn pending_secret_use_envelope(&self, now_ms: i64) -> Result<Vec<ElicitationRecord>> {
        self.read(|conn| {
            readable(
                conn,
                "SELECT elicitation_id,record_json FROM elicitation_records \
                 WHERE state='pending' AND secret_use_envelope=1 AND expires_at_ms>?1",
                [now_ms],
            )
        })
    }

    /// Fetch pending recovery passkey cards for the same read of names.
    pub fn pending_vault_recovery_passkey(&self, now_ms: i64) -> Result<Vec<ElicitationRecord>> {
        self.read(|conn| {
            readable(
                conn,
                "SELECT elicitation_id,record_json FROM elicitation_records \
                 WHERE state='pending' AND vault_recovery_passkey=1 AND expires_at_ms>?1",
                [now_ms],
            )
        })
    }

    /// Answer one card atomically. The module checks operator authorization and
    /// params, sweeps globally, then calls this. Expiry is rechecked inside the
    /// transaction, before choice checks, so time can never grant.
    pub fn answer(&self, id: &str, choice: &str, now_ms: i64) -> Result<Mutation<AnswerOutcome>> {
        self.answer_with_card_picks(
            id,
            choice,
            AnswerProvenance::default(),
            None,
            None,
            CardPicksAnswer::default(),
            now_ms,
        )
    }

    pub fn answer_from_device(
        &self,
        id: &str,
        choice: &str,
        device: Option<&str>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_with_card_picks(
            id,
            choice,
            AnswerProvenance {
                device,
                surface: None,
            },
            None,
            None,
            CardPicksAnswer::default(),
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn answer_with_card_picks(
        &self,
        id: &str,
        choice: &str,
        provenance: AnswerProvenance<'_>,
        envelope: Option<&str>,
        inputs: Option<&Value>,
        card_answer: CardPicksAnswer<'_>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        if self
            .get_phone(id, now_ms)?
            .is_some_and(|r| r.request.kind == "config_plan")
        {
            if envelope.is_some() {
                return Err(refuse(
                    "invalid_params",
                    "envelope_b64url is not a config_plan answer",
                ));
            }
            if inputs.is_some() {
                return Err(refuse(
                    "elicitation_invalid_answer",
                    "config_plan cannot carry inputs",
                ));
            }
            if card_answer.include_worktrees.is_some() {
                return Err(refuse(
                    "elicitation_invalid_choice",
                    "includeWorktrees is not allowed for this choice",
                ));
            }
            return self.answer_unsigned_config_plan(id, choice, provenance.device, now_ms);
        }
        self.answer_card(
            id,
            choice,
            provenance,
            envelope,
            None,
            inputs,
            card_answer,
            GrantApproval::None,
            None,
            now_ms,
        )
    }

    /// Answer a secret-use card, optionally retaining the signed statement's
    /// exact envelope and signature for the filing vault to read.
    #[allow(clippy::too_many_arguments)]
    pub fn answer_secret_use(
        &self,
        id: &str,
        choice: &str,
        provenance: AnswerProvenance<'_>,
        envelope: Option<&str>,
        signature: Option<&str>,
        inputs: Option<&Value>,
        card_answer: CardPicksAnswer<'_>,
        program_computer: Option<&str>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_card(
            id,
            choice,
            provenance,
            envelope,
            signature,
            inputs,
            card_answer,
            GrantApproval::None,
            program_computer,
            now_ms,
        )
    }

    pub fn approve_grant(
        &self,
        id: &str,
        provenance: AnswerProvenance<'_>,
        signature: &GrantSignature,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_card(
            id,
            "approve",
            provenance,
            None,
            None,
            None,
            CardPicksAnswer::default(),
            GrantApproval::Card(signature),
            None,
            now_ms,
        )
    }

    pub fn answer_grant_card(
        &self,
        id: &str,
        choice: &str,
        provenance: AnswerProvenance<'_>,
        approval: GrantApproval<'_>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_card(
            id,
            choice,
            provenance,
            None,
            None,
            None,
            CardPicksAnswer::default(),
            approval,
            None,
            now_ms,
        )
    }

    /// Take the signed permissions of an ordinary card's option and ticks. The
    /// signatures cover all that the answer takes. Without them the same answer is
    /// a choice for this computer, see `answer_with_card_picks`.
    #[allow(clippy::too_many_arguments)]
    pub fn answer_signed_options(
        &self,
        id: &str,
        choice: &str,
        provenance: AnswerProvenance<'_>,
        envelope: Option<&str>,
        inputs: Option<&Value>,
        card_answer: CardPicksAnswer<'_>,
        signatures: &CardSignatures,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_card(
            id,
            choice,
            provenance,
            envelope,
            None,
            inputs,
            card_answer,
            GrantApproval::Options(signatures),
            None,
            now_ms,
        )
    }

    /// Approve an automation install card that carries grant entries. The
    /// signatures cover every grant entry; statement entries keep their
    /// envelope. The signed containers are queued for the
    /// fleet publisher in the answer's transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_flow_install_grants(
        &self,
        id: &str,
        choice: &str,
        provenance: AnswerProvenance<'_>,
        envelope: Option<&str>,
        card_answer: CardPicksAnswer<'_>,
        signatures: &CardSignatures,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        self.answer_card(
            id,
            choice,
            provenance,
            envelope,
            None,
            None,
            card_answer,
            GrantApproval::FlowInstall(signatures),
            None,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_card(
        &self,
        id: &str,
        choice: &str,
        provenance: AnswerProvenance<'_>,
        envelope: Option<&str>,
        secret_use_signature: Option<&str>,
        inputs: Option<&Value>,
        card_answer: CardPicksAnswer<'_>,
        grant_approval: GrantApproval<'_>,
        program_computer: Option<&str>,
        now_ms: i64,
    ) -> Result<Mutation<AnswerOutcome>> {
        let AnswerProvenance { device, surface } = provenance;
        self.transaction(|tx| {
            let Some(mut record) = load_for_apps(tx, id, now_ms)?
                .filter(|record| record.request.vault_recovery_transfer.is_none()) else {
                return Ok(Mutation {
                    value: AnswerOutcome::NotFound,
                    settlements: vec![],
                });
            };
            if let Some(shown) = card_answer.presence.confirmed_card() {
                // Bind the computer's confirmation to the card shown before the prompt.
                let current = match record.state {
                    State::Pending if record.expires_at_ms.is_none_or(|expiry| expiry > now_ms)
                        && !confirms(shown, &record) => Some(record.clone()),
                    State::Withdrawn if shown.elicitation_id == record.elicitation_id => {
                        pending_replacement(tx, id, now_ms)?
                    }
                    _ => None,
                };
                if let Some(record) = current {
                    return Ok(Mutation {
                        value: AnswerOutcome::CardRefused { record, refusal: CardAnswerRefusal::CardChanged },
                        settlements: vec![],
                    });
                }
            }
            if record.request.sandbox_escape.is_some()
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms)
            {
                return Err(refuse("elicitation_expired", "sandbox_escape deadline has passed"));
            }
            if record.session_choice_not_offered(choice) {
                return Ok(Mutation {
                    value: AnswerOutcome::CardRefused { record, refusal: CardAnswerRefusal::ChoiceNotOffered },
                    settlements: vec![],
                });
            }
            if record.request.vault_access.is_some()
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms)
            {
                return Err(refuse("elicitation_expired", "vault_access.expires_at_ms has passed"));
            }
            if record.request.vault_recovery_passkey.is_some()
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms)
            {
                return Err(refuse("elicitation_expired", "vault_recovery_passkey.expires_at_ms has passed"));
            }
            // An answered card's own answer may be sent again after the deadline,
            // when its reply was lost, and has to read what was decided.
            if record.request.grant.is_some()
                && record.state != State::Answered
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms)
            {
                return Err(refuse("elicitation_expired", "grant card expiry has passed"));
            }
            let grant_containers = grant_cards::containers(&record, choice, grant_approval)?;
            let option_containers =
                option_grants::signed(&record, choice, card_answer.selections, grant_approval)?;
            let grant_local_answer = grant_cards::local_answer(&record, choice, provenance, grant_approval)?;
            let choice_visible = card_answer.choice_visible(&record.request, choice);
            let include_worktrees = card_answer.include_worktrees(&record.request, choice).map_err(Error::Refused)?;
            let sealed_inputs = record.request.answer_inputs(choice, inputs).map_err(Error::Refused)?;
            let fingerprint = cingulate_decode::sealed_answer_fingerprint(choice, &sealed_inputs);
            if record.request.is_secret_card()
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms)
            {
                return Err(refuse(
                    "elicitation_expired",
                    "secret use request has expired",
                ));
            }
            let flow_secrets = record
                .request
                .retained_flow_install_secrets()
                .map_err(Error::Refused)?;
            let flow_containers =
                flow_grant_containers(&record.request, flow_secrets.as_ref(), choice, grant_approval)?;
            let containers = || grant_containers.iter().map(|(id, bytes)| (id, bytes))
                .chain(flow_containers.iter().map(|(_, id, bytes)| (id, bytes)))
                .chain(option_containers.iter().map(|signed| (&signed.grant_id, &signed.container)));
            // The handler sets operator_app provenance after checking the
            // daemon's route stamp. The desktop asks the vault to authorize
            // Allow first; there is no phone envelope for Cingulate to record.
            let desktop_choice = surface == Some("operator_app")
                && device.is_none()
                && envelope.is_none()
                && secret_use_signature.is_none()
                && inputs.is_none()
                && record.request.allows_trusted_desktop_vault_answer();
            let secret_answer = if desktop_choice {
                None
            } else if let Some(body) = &flow_secrets {
                let decision = record
                    .request
                    .options
                    .iter()
                    .find(|option| option.id == choice)
                    .map(|option| {
                        if option.effect == "grant" {
                            "allow"
                        } else {
                            "decline"
                        }
                    })
                    .ok_or_else(|| {
                        refuse("elicitation_invalid_choice", "choice must name an option")
                    })?;
                body.answer(decision, device, envelope)
                    .map_err(Error::Refused)?
            } else {
                record
                    .request
                    .secret_use
                    .as_ref()
                    .map(|body| {
                        body.answer_with_signature(choice, device, envelope, secret_use_signature)
                    })
                    .transpose()
                    .map_err(Error::Refused)?
            };
            if !record.request.is_secret_card() && envelope.is_some() {
                return Err(refuse(
                    "invalid_params",
                    "envelope_b64url requires a vault approval card",
                ));
            }
            if record.request.secret_use.is_none() && secret_use_signature.is_some() {
                return Err(refuse(
                    "elicitation_invalid_answer",
                    "signature_b64url requires a secret_use answer",
                ));
            }
            let mut settlements = Vec::new();
            if record.state == State::Pending
                && record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms)
            {
                expire(tx, &mut record, now_ms)?;
                settlements.push(record.clone());
            }
            let value = if record.state != State::Pending {
                if record.state == State::Answered
                    && choice_visible
                    && record.answered_choice_id.as_deref() == Some(choice)
                    && record.secret_use_answer == secret_answer
                    && record.include_worktrees == include_worktrees
                    && record.selections.as_ref() == card_answer.selections
                    && card_answer.check(&record, choice).is_ok()
                    && record.grant_local_answer == grant_local_answer
                    && grant_cards::matches(tx, &record, containers())?
                    && tx.query_row(
                        "SELECT sealed_answer_sha256 FROM elicitation_answers WHERE elicitation_id=?1",
                        [id], |row| row.get::<_, Option<String>>(0),
                    )?.is_none_or(|old| old == fingerprint)
                {
                    AnswerOutcome::AlreadyAnswered(record)
                } else {
                    AnswerOutcome::Conflict(record)
                }
            } else {
                if !choice_visible || !record
                    .request
                    .options
                    .iter()
                    .any(|option| option.id == choice)
                {
                    return Err(refuse(
                        "elicitation_invalid_choice",
                        "choice must name an option",
                    ));
                }
                if let Some(refusal) = grant_cards::hour_refusal(&grant_containers, grant_approval, now_ms) {
                    return Ok(Mutation {
                        value: AnswerOutcome::CardRefused { record, refusal },
                        settlements,
                    });
                }
                grant_cards::refuse_ended_approval(
                    &record.request,
                    flow_secrets.as_ref(),
                    choice,
                    now_ms,
                )?;
                let signs_options = !option_containers.is_empty();
                if signs_options {
                    option_grants::refuse_ended(&record, choice, card_answer.selections, now_ms)?;
                }
                let presence = match card_answer.check(&record, choice)
                    .and_then(|required| card_answer.verified(required, signs_options)) {
                    Ok(verified) => verified,
                    Err(refusal) => return Ok(Mutation {
                        value: AnswerOutcome::CardRefused { record, refusal },
                        settlements,
                    }),
                };
                record.selections = card_answer.selections.cloned();
                record.presence = presence.then(|| "verified".to_owned());
                record.answered_device = device.map(str::to_owned);
                record.answered_surface = surface.map(str::to_owned);
                record.secret_use_answer = secret_answer;
                record.grant_local_answer = grant_local_answer;
                record.include_worktrees = include_worktrees;
                record.input_supplied = !sealed_inputs.is_empty();
                record.option_grant_containers = signs_options.then(|| option_containers.clone());
                self.commit_answer(
                    tx,
                    &mut record,
                    choice,
                    now_ms,
                    program_computer,
                )?;
                for (grant_id, bytes) in containers() {
                    let queued = tx.execute(
                        "INSERT INTO grant_card_outbox (grant_id, elicitation_id, container, state, deliver_until_ms, answered_sha256) \
                         VALUES (?1, ?2, ?3, 'unpublished', json_extract(CAST(?3 AS TEXT), '$.record.deliver_until_ms'), ?4) \
                         ON CONFLICT(grant_id) DO NOTHING",
                        params![grant_id, id, bytes, format!("{:x}", Sha256::digest(bytes))],
                    )?;
                    // Filing refuses a repeated record. Only cards that an older
                    // version left open can still share one.
                    if queued == 0 {
                        return Err(refuse(
                            "elicitation_request_conflict",
                            "this permission was already approved on another card",
                        ));
                    }
                }
                if record.request.inputs.as_ref().is_some_and(|inputs| !inputs.is_empty()) {
                    tx.execute(
                        "UPDATE elicitation_answers SET sealed_inputs_json=?2,sealed_answer_sha256=?3 WHERE elicitation_id=?1",
                        params![id, record.input_supplied.then(|| serde_json::to_string(&sealed_inputs)).transpose()?, fingerprint],
                    )?;
                }
                settlements.push(record.clone());
                AnswerOutcome::Answered(record)
            };
            Ok(Mutation { value, settlements })
        })
    }

    pub fn withdraw(
        &self,
        owner: &str,
        id: &str,
        now_ms: i64,
    ) -> Result<Mutation<ElicitationRecord>> {
        self.withdraw_with_reason(owner, id, None, now_ms)
    }

    /// Withdraw a card and keep the requester's reason on it. Only this call's
    /// own withdrawal records one: a card that was already settled, or that is
    /// past its deadline, keeps the outcome it has.
    pub fn withdraw_with_reason(
        &self,
        owner: &str,
        id: &str,
        reason: Option<&str>,
        now_ms: i64,
    ) -> Result<Mutation<ElicitationRecord>> {
        self.transaction(|tx| {
            let mut record = owned(tx, owner, id, now_ms)?;
            if let Some(reason) = reason {
                if reason != ACCESS_ADDED {
                    return Err(refuse(
                        "elicitation_invalid_request",
                        "reason must be access_added or omitted",
                    ));
                }
                if record.request.sign_in.is_none() {
                    return Err(refuse(
                        "elicitation_invalid_request",
                        "reason access_added requires a card with sign_in",
                    ));
                }
            }
            release_inputs(tx, id)?;
            let mut settlements = Vec::new();
            if record.state == State::Pending {
                if record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms) {
                    expire(tx, &mut record, now_ms)?;
                } else {
                    record.withdrawn_reason = reason.map(str::to_owned);
                    terminal(tx, &mut record, State::Withdrawn, None, now_ms, now_ms)?;
                }
                settlements.push(record.clone());
            }
            Ok(Mutation {
                value: record,
                settlements,
            })
        })
    }

    /// Record that the requester stopped holding the agent's call for this card.
    /// Only settlements committed after this mark queue a `consent_answered`
    /// notice. Because the mark and every settlement are serialized store
    /// transactions, each card is either settled while held (no notice) or
    /// settled after detach (one notice). A settled card is returned unchanged,
    /// a repeat returns the current record, and a repeat never undoes the mark;
    /// only an in-place dedup refresh in `create` clears it. The same holds for
    /// `session_ended`, which a repeat can add.
    pub fn detach(
        &self,
        owner: &str,
        id: &str,
        session_ended: bool,
        now_ms: i64,
    ) -> Result<Mutation<ElicitationRecord>> {
        self.transaction(|tx| {
            let mut record = owned(tx, owner, id, now_ms)?;
            let saved_secret = (record.request.kind == "secret_use"
                || record.requester == principal::VAULT)
                && record.late_answer_chat().is_some();
            if record.request.kind != "consent" && !saved_secret {
                return Err(refuse(
                    "elicitation_requester_refused",
                    "consent.detach is admitted only for kind consent, and for cards about a saved secret that a chat asked for",
                ));
            }
            let mut settlements = Vec::new();
            if record.state == State::Pending {
                if record.expires_at_ms.is_some_and(|expiry| expiry <= now_ms) {
                    // The card was already due, so it settled while still held.
                    expire(tx, &mut record, now_ms)?;
                    settlements.push(record.clone());
                } else if !record.detached || (session_ended && !record.session_ended) {
                    record.detached = true;
                    record.session_ended |= session_ended;
                    save(tx, &record)?;
                }
            }
            // A card answered just before is handed over with this reply. Its
            // requester has let go of the call and may not read it again.
            load_containers(tx, &mut record)?;
            Ok(Mutation {
                value: record,
                settlements,
            })
        })
    }

    pub fn report_execution(
        &self,
        owner: &str,
        id: &str,
        execution: &str,
        reason: Option<&str>,
        now_ms: i64,
    ) -> Result<ElicitationRecord> {
        self.transaction(|tx| {
            let mut record = owned_retained(tx, owner, id, now_ms)?;
            if reason.is_some_and(|reason| {
                execution != "approved_not_executed"
                    || reason.is_empty()
                    || reason.len() > 64
                    || !reason.as_bytes()[0].is_ascii_lowercase()
                    || !reason.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            }) {
                return Err(refuse("elicitation_invalid_execution", "reason requires approved_not_executed and a lowercase snake_case code of 1 to 64 bytes"));
            }
            if record.request.kind == "flow_decision"
                || record.request.sandbox_escape.as_ref().is_some_and(|body| {
                    !record.answered_choice_id.as_deref().is_some_and(|choice| body.approves(choice))
                })
                || !matches!(
                    execution,
                    "executed" | "approved_not_executed" | "outcome_unknown"
                )
            {
                return Err(refuse(
                    "elicitation_invalid_execution",
                    "invalid execution outcome",
                ));
            }
            if record.state != State::Answered {
                return Err(refuse(
                    "elicitation_store_error",
                    "execution requires an answered card",
                ));
            }
            record.execution = Some(execution.into());
            record.execution_reason = reason.map(str::to_owned);
            save(tx, &record)?;
            Ok(record)
        })
    }

    /// Inspect at most `limit` answered cards that still have their content, and
    /// return the eligible ones. Advance by the scanned id even for ineligible
    /// cards to bound work and avoid starvation.
    pub fn execution_candidates(
        &self,
        after: Option<&str>,
        limit: usize,
        now_ms: i64,
    ) -> Result<ExecutionPage> {
        self.read(|conn| {
            let ids = ids(conn, ANSWERED_WITH_CONTENT, params![after, limit as i64])?;
            let mut records = Vec::new();
            for id in &ids {
                if let Some(record) = load_retained(conn, id, now_ms)?.filter(|record| {
                    record.request.kind == "consent"
                        && record.state == State::Answered
                        && record.asker.is_some()
                        && record.execution.is_none()
                }) {
                    records.push(record);
                }
            }
            Ok(ExecutionPage {
                records,
                after: ids.last().cloned(),
            })
        })
    }

    /// Recheck eligibility and install the backstop atomically with requester reports.
    pub fn execution_session_ended(&self, id: &str, now_ms: i64) -> Result<()> {
        self.transaction(|tx| {
            let Some(mut record) = load_retained(tx, id, now_ms)? else {
                return Ok(());
            };
            if record.request.kind == "consent"
                && record.state == State::Answered
                && record.asker.is_some()
                && record.execution.is_none()
            {
                record.execution = Some("approved_not_executed".into());
                record.execution_reason = Some("session_ended".into());
                save(tx, &record)?;
            }
            Ok(())
        })
    }

    /// Withdraw every pending card with a temporary preview whose text this
    /// process does not hold (`held` returns false for its id). The text lives
    /// only in memory, so after a restart such a card can never be approved.
    /// Each withdrawal carries `withdrawn_reason: preview_unavailable` and goes
    /// through the ordinary withdrawal path, notices included.
    pub fn withdraw_unavailable_previews(
        &self,
        held: impl Fn(&str) -> bool,
        now_ms: i64,
    ) -> Result<Vec<ElicitationRecord>> {
        self.transaction(|tx| {
            let ids = ids(
                tx,
                "SELECT elicitation_id FROM elicitation_records \
                 WHERE state='pending' AND transient_preview=1 ORDER BY elicitation_id",
                [],
            )?;
            let mut settlements = Vec::new();
            for id in ids.into_iter().filter(|id| !held(id)) {
                let Some(mut record) = load(tx, &id)? else {
                    unreadable::settle(tx, &id, State::Withdrawn, now_ms)?;
                    continue;
                };
                record.withdrawn_reason = Some("preview_unavailable".into());
                terminal(tx, &mut record, State::Withdrawn, None, now_ms, now_ms)?;
                settlements.push(record);
            }
            Ok(settlements)
        })
    }

    /// Prune first, then settle every pending due card, including downtime
    /// expiries. Returned records represent only this transaction's settlements.
    pub fn sweep(&self, now_ms: i64) -> Result<Vec<ElicitationRecord>> {
        let (settlements, forgotten) = self.transaction(|tx| {
            prune(tx, now_ms, self.change_log_rows)?;
            let forgotten = history::forget_requests(tx, now_ms)?;
            let ids = ids(
                tx,
                "SELECT elicitation_id FROM elicitation_records \
                WHERE state='pending' AND expires_at_ms<=?1 ORDER BY expires_at_ms,elicitation_id",
                [now_ms],
            )?;
            let mut settlements = Vec::new();
            for id in ids {
                let Some(mut record) = load(tx, &id)? else {
                    unreadable::settle(tx, &id, State::Expired, now_ms)?;
                    continue;
                };
                expire(tx, &mut record, now_ms)?;
                settlements.push(record);
            }
            Ok((settlements, forgotten))
        })?;
        if forgotten > 0 {
            self.empty_write_ahead_log();
        }
        Ok(settlements)
    }

    /// Each feed's rows and global high-water are one consistent read snapshot.
    pub fn answers(&self, owner: &str, since: i64, now_ms: i64) -> Result<Feed> {
        self.feed(FeedOf::Owner(owner), since, now_ms)
    }

    /// The answers to all cards of a module, whatever session it filed them for. This
    /// reader has a position of its own.
    pub fn answers_of_module(&self, module: &str, since: i64, now_ms: i64) -> Result<Feed> {
        self.feed(FeedOf::Module(&ModuleCards::new(module)), since, now_ms)
    }

    /// Caller restricts this feed to reserved:prefrontal. Owner acks do not
    /// hide outcomes, but retention deletes acknowledged outcomes after 24 hours.
    pub fn outcomes(&self, since: i64, now_ms: i64) -> Result<Feed> {
        self.feed(FeedOf::Everybody, since, now_ms)
    }

    fn feed(&self, of: FeedOf<'_>, since: i64, now_ms: i64) -> Result<Feed> {
        if since < 0 {
            return Err(refuse(
                "elicitation_invalid_request",
                "since must be nonnegative",
            ));
        }
        self.read(|conn| {
            continue_above(conn, since)?;
            let tx = conn.unchecked_transaction()?;
            let mut cursor = last_position(&tx)?;
            let (feed, reader, sql) = match of {
                FeedOf::Owner(owner) => ("answers", owner, OWNER_FEED),
                FeedOf::Module(cards) => ("answers", cards.reader.as_str(), MODULE_FEED),
                FeedOf::Everybody => ("outcomes", "", OUTCOMES_FEED),
            };
            let mark = FeedMark::load(&tx, feed, reader)?;
            let since = mark.limit(since);
            let received = mark.received.max(since);
            let mut stmt = tx.prepare(sql)?;
            let mut rows = match of {
                FeedOf::Owner(owner) => stmt.query(params![since, owner])?,
                FeedOf::Module(cards) => stmt.query(params![since, cards.from, cards.to])?,
                FeedOf::Everybody => stmt.query([since])?,
            };
            let mut records = Vec::new();
            let mut bytes = 0;
            let mut last_cursor = since;
            let mut continuation = None;
            // One row at a time: behind this page, any number of large cards can wait.
            while let Some(row) = rows.next()? {
                let (id, at, raw, row_cursor): (String, i64, Option<String>, i64) =
                    (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?);
                let retained = raw
                    .filter(|_| now_ms.saturating_sub(at) < RETENTION_MS)
                    .and_then(|raw| unreadable::decode::<ElicitationRecord>(&id, &raw));
                let tombstone = || json!({"elicitation_id":id,"state":"expired","settled_at":at});
                let mut value = match retained {
                    Some(record) if matches!(of, FeedOf::Everybody) => record.outcome_wire(),
                    Some(mut record) => match load_containers(&tx, &mut record) {
                        Ok(()) => record.requester_read_wire(None),
                        // One of its permissions is missing, or a newer release
                        // filed it with a payload this one doesn't understand.
                        // Neither makes the other answers on this page unusable.
                        Err(Error::Sqlite(rusqlite::Error::QueryReturnedNoRows) | Error::Refused(_)) => {
                            unreadable::report_missing_permission(&id);
                            tombstone()
                        }
                        Err(error) => return Err(error),
                    },
                    None => tombstone(),
                };
                // Both feeds keep package bodies. Their only readers are the card's
                // requester (answers) and prefrontal (outcomes), which check an answered
                // card against the one that was sent. Only phone-facing lists drop the
                // bodies. A card that is filed now always fits a page.
                let mut size = serde_json::to_vec(&value)?.len() + 1;
                if size > PAGE_RECORD_BYTES {
                    value = card_size::without_content(value);
                    size = serde_json::to_vec(&value)?.len() + 1;
                }
                if bytes + size > PAGE_RECORD_BYTES {
                    // A page cursor may acknowledge only the rows actually returned.
                    cursor = last_cursor;
                    continuation = Some(last_cursor);
                    break;
                }
                bytes += size;
                last_cursor = row_cursor;
                records.push(value);
            }
            drop(rows);
            drop(stmt);
            tx.commit()?;
            // Write separately: a full disk may cause a repeat, but must not
            // keep a reader from getting the answers it came for.
            let served = if records.is_empty() { mark.served } else { cursor };
            if served != mark.served || received != mark.received {
                if let Err(error) = conn.execute(
                    "INSERT INTO answer_feed_positions (feed,owner,served,received) VALUES (?1,?2,?3,?4) \
                     ON CONFLICT(feed,owner) DO UPDATE SET served=excluded.served, received=excluded.received",
                    params![feed, reader, served, received],
                ) {
                    tracing::warn!(%error, "could not remember the feed position; answers may repeat");
                }
            }
            Ok(Feed {
                records,
                cursor,
                continuation,
            })
        })
    }

    pub fn ack(&self, owner: &str, cursor: i64) -> Result<()> {
        if cursor < 0 {
            return Err(refuse(
                "elicitation_invalid_request",
                "cursor must be nonnegative",
            ));
        }
        self.transaction(|tx| {
            let cursor = FeedMark::load(tx, "answers", owner)?.limit(cursor);
            tx.execute(
                // A repeat must not write: every written row wakes all open watches, even
                // if its value stays the same.
                "UPDATE elicitation_records SET acknowledged=1 WHERE owner=?1 AND acknowledged=0 \
                 AND elicitation_id IN (SELECT elicitation_id FROM elicitation_answers \
                 WHERE owner=?1 AND cursor<=?2)",
                params![owner, cursor],
            )?;
            Ok(())
        })
    }

    /// Acknowledge what `answers_of_module` gave, for every session of the module.
    pub fn ack_of_module(&self, module: &str, cursor: i64) -> Result<()> {
        let cards = ModuleCards::new(module);
        self.transaction(|tx| {
            let cursor = FeedMark::load(tx, "answers", &cards.reader)?.limit(cursor);
            tx.execute(
                "UPDATE elicitation_records SET acknowledged=1 WHERE acknowledged=0 \
                 AND elicitation_id IN (SELECT elicitation_id FROM elicitation_answers \
                 WHERE owner>=?1 AND owner<?2 AND cursor<=?3)",
                params![cards.from, cards.to, cursor],
            )?;
            Ok(())
        })
    }
}

/// An open card with this key and content that the same service filed for the same
/// Fonso in another session of the same project, such as an earlier run of a program,
/// if that session has ended. It moves to the session that asks now, so that the person
/// isn't asked the same twice and the answer goes to the one who waits.
fn left_behind(
    conn: &Connection,
    identity: &RequestIdentity,
    dedup_key: &str,
    request: &ConsentRequest,
    now_ms: i64,
) -> Result<Option<ElicitationRecord>> {
    if request.kind != "consent"
        || !identity.requester.starts_with("reserved:")
        || identity.subject.agent_id.is_none()
    {
        return Ok(None);
    }
    let cards = ModuleCards::new(&identity.requester);
    let open: Vec<ElicitationRecord> = readable(
        conn,
        "SELECT elicitation_id,record_json FROM elicitation_records \
         WHERE owner>=?1 AND owner<?2 AND dedup_key=?3 AND state='pending' \
         ORDER BY elicitation_id",
        params![cards.from, cards.to, dedup_key],
    )?;
    let Some(mut card) = open.into_iter().find(|card| {
        card.session_ended
            && card.project_id == identity.project_id
            && card.expires_at_ms.is_none_or(|expiry| expiry > now_ms)
            && card.subject.via_worker == identity.subject.via_worker
            && card.quick_session == identity.quick_session
            && same_content(card, request, &identity.subject)
    }) else {
        return Ok(None);
    };
    conn.execute(
        "UPDATE elicitation_records SET owner=?2 WHERE elicitation_id=?1",
        [&card.elicitation_id, &identity.owner],
    )?;
    card.asker = identity.asker.clone();
    card.head = identity.head.clone();
    Ok(Some(card))
}

/// Whose settled cards a feed lists.
#[derive(Clone, Copy)]
enum FeedOf<'a> {
    Owner(&'a str),
    Module(&'a ModuleCards),
    Everybody,
}

/// The owners of a module's cards. An owner is the JSON list of the module and the
/// session it filed for, so they all begin with the same text up to the comma.
struct ModuleCards {
    from: String,
    /// The first text after all of them: a minus sign follows the comma in ASCII.
    to: String,
    /// The name of this reader, which is nobody's owner.
    reader: String,
}

impl ModuleCards {
    fn new(module: &str) -> Self {
        let reader = json!([module]).to_string();
        let start = &reader[..reader.len() - 1];
        Self {
            from: format!("{start},"),
            to: format!("{start}-"),
            reader,
        }
    }
}

// The two feeds are separate statements: with both conditions in one, SQLite
// can't use the index on the owner and reads every settlement for each caller.
const OWNER_FEED: &str = "SELECT r.elicitation_id,a.settled_at_ms,r.record_json,a.cursor \
     FROM elicitation_answers a JOIN elicitation_records r USING(elicitation_id) \
     WHERE a.owner=?2 AND a.cursor>?1 AND r.acknowledged=0 \
     AND r.state IN ('answered','expired') ORDER BY a.cursor";
const MODULE_FEED: &str = "SELECT r.elicitation_id,a.settled_at_ms,r.record_json,a.cursor \
     FROM elicitation_answers a JOIN elicitation_records r USING(elicitation_id) \
     WHERE a.owner>=?2 AND a.owner<?3 AND a.cursor>?1 AND r.acknowledged=0 \
     AND r.state IN ('answered','expired') ORDER BY a.cursor";
const OUTCOMES_FEED: &str = "SELECT r.elicitation_id,a.settled_at_ms,r.record_json,a.cursor \
     FROM elicitation_answers a JOIN elicitation_records r USING(elicitation_id) \
     WHERE a.cursor>?1 AND r.sandbox_escape=0 AND r.vault_access=0 \
     AND r.vault_recovery_passkey=0 AND r.grant_card=0 AND r.vault_recovery_transfer=0 ORDER BY a.cursor";
// The plus sign keeps SQLite from the index of all cards of an owner, which also holds
// the closed ones.
const OPEN_CARDS_OF_OWNER: &str = "SELECT COUNT(*) FROM elicitation_records \
     WHERE +owner=?1 AND state='pending' AND (expires_at_ms IS NULL OR expires_at_ms>?2)";
const ANSWERED_WITH_CONTENT: &str = "SELECT elicitation_id FROM elicitation_records \
     WHERE state='answered' AND record_json IS NOT NULL \
     AND elicitation_id>COALESCE(?1,'') ORDER BY elicitation_id LIMIT ?2";

/// `None` if there is no such card, if its content is gone, or if this version
/// can't read it.
fn load(conn: &Connection, id: &str) -> Result<Option<ElicitationRecord>> {
    let raw: Option<Option<String>> = conn
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(raw.flatten().and_then(|raw| unreadable::decode(id, &raw)))
}

/// Run a query for `elicitation_id,record_json` and decode the rows, without the
/// ones this version can't read.
fn readable<T: serde::de::DeserializeOwned, P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<T>> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        let (id, raw): (String, String) = (row.get(0)?, row.get(1)?);
        records.extend(unreadable::decode(&id, &raw));
    }
    Ok(records)
}

/// The grant signatures an answer carries. Only an approval of a card that
/// holds grants may carry any.
#[derive(Clone, Copy)]
pub enum GrantApproval<'a> {
    None,
    /// A grant card's one signature.
    Card(&'a GrantSignature),
    /// The signatures of a chosen alternative or of a batch's records.
    GrantCard(&'a CardSignatures),
    /// The signature of the hour that starts with the yes, and the time of the yes.
    Hour(&'a GrantSignature, i64),
    /// The filed statement's signed local decision from a paired device.
    Local(&'a Value),
    /// The signatures of an automation install card's grant entries.
    FlowInstall(&'a CardSignatures),
    /// The signatures of what an answer takes on an ordinary card.
    Options(&'a CardSignatures),
}

/// One signed container of an automation install card: the grant entry's
/// request id, the grant id and the container bytes.
type FlowContainer = (String, String, Vec<u8>);

fn earliest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    a.into_iter().chain(b).min()
}

fn chooses_grant(request: &ConsentRequest, choice: &str) -> bool {
    request
        .options
        .iter()
        .any(|option| option.id == choice && option.effect == "grant")
}

/// Sign every grant entry of an automation install card being approved, in
/// entry order.
fn flow_grant_containers(
    request: &ConsentRequest,
    flow_secrets: Option<&FlowInstallSecrets>,
    choice: &str,
    approval: GrantApproval<'_>,
) -> Result<Vec<FlowContainer>> {
    let grants = flow_secrets.map_or(&[][..], |body| &body.grants[..]);
    let approves = chooses_grant(request, choice);
    match approval {
        GrantApproval::FlowInstall(signatures) => {
            let Some(body) = flow_secrets.filter(|_| approves && !grants.is_empty()) else {
                return Err(refuse(
                    "elicitation_invalid_answer",
                    "signatures require approving an automation install with grant entries",
                ));
            };
            let containers = signatures
                .containers(&body.signed_things())
                .map_err(Error::Refused)?;
            Ok(grants
                .iter()
                .zip(containers)
                .map(|(grant, (grant_id, bytes))| (grant.request_id.clone(), grant_id, bytes))
                .collect())
        }
        _ if approves && !grants.is_empty() => Err(refuse(
            "elicitation_invalid_answer",
            "approving an automation install with grant entries requires their signatures",
        )),
        _ => Ok(Vec::new()),
    }
}

/// The signed containers of an approved automation install card, in entry
/// order. Declined, expired and withdrawn cards have none.
fn load_flow_grant_containers(
    conn: &Connection,
    record: &ElicitationRecord,
) -> Result<Vec<FlowContainer>> {
    let approved = record.state == State::Answered
        && record
            .answered_choice_id
            .as_deref()
            .is_some_and(|choice| chooses_grant(&record.request, choice));
    if !approved {
        return Ok(Vec::new());
    }
    let Some(body) = record
        .request
        .retained_flow_install_secrets()
        .map_err(Error::Refused)?
    else {
        return Ok(Vec::new());
    };
    body.grants
        .iter()
        .map(|grant| {
            let bytes = grant_cards::container(conn, &record.elicitation_id, &grant.grant_id)?;
            Ok((grant.request_id.clone(), grant.grant_id.clone(), bytes))
        })
        .collect()
}

fn flow_grant_container_wire(
    conn: &Connection,
    record: &ElicitationRecord,
) -> Result<Option<Vec<FlowGrantContainer>>> {
    let containers = load_flow_grant_containers(conn, record)?;
    Ok((!containers.is_empty()).then(|| {
        containers
            .into_iter()
            .map(|(request_id, grant_id, bytes)| FlowGrantContainer {
                request_id,
                grant_id,
                container_b64url: URL_SAFE_NO_PAD.encode(bytes),
            })
            .collect()
    }))
}

/// Add the signed permissions of an answered card, which only its requester gets.
/// They stay in `grant_card_outbox`, where they wait for the hub, so load them after
/// the last `save` of the record.
fn load_containers(conn: &Connection, record: &mut ElicitationRecord) -> Result<()> {
    record.grant_container_b64url =
        load_grant_container(conn, record)?.map(|bytes| URL_SAFE_NO_PAD.encode(bytes));
    record.grant_containers = flow_grant_container_wire(conn, record)?;
    record.batch_grant_containers = grant_cards::batch_wire(conn, record)?;
    record.option_grant_containers = option_grants::load(conn, record)?;
    Ok(())
}

fn load_grant_container(conn: &Connection, record: &ElicitationRecord) -> Result<Option<Vec<u8>>> {
    let Some(grant) = &record.request.grant else {
        return Ok(None);
    };
    let (State::Answered, Some(choice)) = (record.state, &record.answered_choice_id) else {
        return Ok(None);
    };
    let single = matches!(grant, cingulate_decode::GrantRequest::Single(_)) && choice == "approve";
    let picked = choice
        .strip_prefix("grant:")
        .filter(|_| grant.alternatives());
    if !single && picked.is_none() {
        return Ok(None);
    }
    let payloads = grant.payloads().map_err(Error::Refused)?;
    let id = picked.unwrap_or_else(|| payloads[0].grant_id());
    grant_cards::container(conn, &record.elicitation_id, id).map(Some)
}

/// An open card, or a settled one within `RETENTION_MS`. That time counts from
/// when the outcome was recorded (`settled_at_ms`) and not from `answered_at_ms`,
/// which is the deadline for an expired card: after a weekend of sleep the
/// requester still has a day to read that its card expired.
fn load_retained(conn: &Connection, id: &str, now_ms: i64) -> Result<Option<ElicitationRecord>> {
    let settled_at_ms: Option<i64> = conn
        .query_row(
            "SELECT settled_at_ms FROM elicitation_records WHERE elicitation_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    if settled_at_ms.is_some_and(|at| now_ms.saturating_sub(at) >= RETENTION_MS) {
        return Ok(None);
    }
    load(conn, id)
}

/// A retained card with what decides the label of its answered choice: whether the
/// answer was signed.
fn load_for_apps(conn: &Connection, id: &str, now_ms: i64) -> Result<Option<ElicitationRecord>> {
    let Some(mut record) = load_retained(conn, id, now_ms)? else {
        return Ok(None);
    };
    if record
        .request
        .options
        .iter()
        .any(|option| option.local_label.is_some() && record.took(option))
    {
        // An answer signs all the chosen permissions or none. The card id
        // suffices even when this version can't decode the payload.
        let linked: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grant_card_outbox WHERE elicitation_id=?1)",
            [id],
            |row| row.get(0),
        )?;
        // Until 0.86, signing an expired permission again cleared the card id.
        record.signed_option_label =
            linked || matches!(option_grants::load(conn, &record), Ok(Some(_)));
    }
    Ok(Some(record))
}

fn visible(conn: &Connection, id: &str, now_ms: i64) -> Result<Option<ElicitationRecord>> {
    let acknowledged: Option<bool> = conn
        .query_row(
            "SELECT acknowledged FROM elicitation_records WHERE elicitation_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if acknowledged == Some(true) {
        return Ok(None);
    }
    load_retained(conn, id, now_ms)
}

fn owned(conn: &Connection, owner: &str, id: &str, now_ms: i64) -> Result<ElicitationRecord> {
    check_owner(conn, owner, id)?;
    visible(conn, id, now_ms)?
        .ok_or_else(|| refuse("elicitation_not_found", "elicitation is no longer retained"))
}

fn owned_retained(
    conn: &Connection,
    owner: &str,
    id: &str,
    now_ms: i64,
) -> Result<ElicitationRecord> {
    check_owner(conn, owner, id)?;
    load_retained(conn, id, now_ms)?
        .ok_or_else(|| refuse("elicitation_not_found", "elicitation is no longer retained"))
}

fn check_owner(conn: &Connection, owner: &str, id: &str) -> Result<()> {
    let stored_owner: Option<String> = conn
        .query_row(
            "SELECT owner FROM elicitation_records WHERE elicitation_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if stored_owner.as_deref() != Some(owner) {
        return Err(refuse(
            "elicitation_not_owner",
            "elicitation has no matching owner",
        ));
    }
    Ok(())
}

const LONGEST_BACKOFF_MS: i64 = 60_000;

/// Shared exponential retry delay for maintenance work; attempts are zero-based.
pub fn maintenance_backoff_ms(attempts: u32) -> i64 {
    (250_i64.saturating_mul(1_i64 << attempts.min(8))).min(LONGEST_BACKOFF_MS)
}

/// Whether a retry still has to wait. A retry time further ahead than the
/// longest delay comes from a clock that was ahead then and has been set back
/// since; waiting for it could take hours.
pub fn retry_waits(retry_at_ms: i64, now_ms: i64) -> bool {
    retry_at_ms > now_ms && retry_at_ms.saturating_sub(now_ms) <= LONGEST_BACKOFF_MS
}

fn ids<P: rusqlite::Params>(conn: &Connection, sql: &str, params: P) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, |row| row.get(0))?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

fn pending_replacement(
    conn: &Connection,
    id: &str,
    now_ms: i64,
) -> Result<Option<ElicitationRecord>> {
    let replacement: Option<String> = conn
        .query_row(
            "SELECT next.elicitation_id FROM elicitation_records AS old
             JOIN elicitation_records AS next ON next.owner=old.owner AND next.dedup_key=old.dedup_key
             WHERE old.elicitation_id=?1 AND next.state='pending'
             AND (next.expires_at_ms IS NULL OR next.expires_at_ms>?2)",
            params![id, now_ms],
            |row| row.get(0),
        )
        .optional()?;
    match replacement {
        Some(id) => load(conn, &id),
        None => Ok(None),
    }
}

/// Whether a check that was passed for the card `shown` holds for what is open
/// now. A requester that repeats its call files the same card again, with a new
/// deadline and reference, and one card stands for both calls. That must not
/// send the person through the check again.
fn confirms(shown: &ElicitationRecord, now: &ElicitationRecord) -> bool {
    // As filed. A new setting changes neither what the person read nor that the
    // check was passed.
    let filed = |card: &ElicitationRecord| {
        (
            card.request.require_presence == Some(true),
            card.request.is_everyday(),
        )
    };
    shown.elicitation_id == now.elicitation_id
        && same_content(shown, &now.request, &now.subject)
        && shown.request.picks_digest == now.request.picks_digest
        && filed(shown) == filed(now)
}

fn same_content(old: &ElicitationRecord, request: &ConsentRequest, subject: &Subject) -> bool {
    // A filer mints a new id for the same permission every time.
    if old.request.comparable_option_grants() != request.comparable_option_grants() {
        return false;
    }
    let mut previous = old.request.clone();
    let mut next = request.clone();
    let both_sign_in = previous.sign_in.is_some() && next.sign_in.is_some();
    let changed_digest = previous.picks_digest != next.picks_digest;
    for request in [&mut previous, &mut next] {
        record::omit_refreshable_words(request, changed_digest, both_sign_in);
    }
    for option in previous.options.iter_mut().chain(&mut next.options) {
        option.grant = None;
    }
    previous.dedup_key = None;
    next.dedup_key = None;
    // The id only picks the picture beside the service's name.
    previous.target.id = None;
    next.target.id = None;
    // Reply correlation can change on a refresh without replacing the card.
    previous.requester_ref = None;
    next.requester_ref = None;
    // Text about an unanswered card describes behavior without changing it.
    previous.no_answer = None;
    next.no_answer = None;
    previous.require_presence = None;
    next.require_presence = None;
    previous.everyday = None;
    next.everyday = None;
    // An answer echoes the digest of the picks it was built from, so picks may
    // change in place if their digest does. Other picks under the same digest
    // would take an answer that was given to the old ones.
    if previous.picks_digest == next.picks_digest && !card_picks::same_picks(&previous, &next) {
        return false;
    }
    previous.card_picks = None;
    next.card_picks = None;
    previous.picks_digest = None;
    next.picks_digest = None;
    previous.expires_in_ms = None;
    next.expires_in_ms = None;
    previous.requested_schema = None;
    next.requested_schema = None;
    // The person signs the plan of a settings card, not the text or decline code
    // that describes it. New display information doesn't replace the card.
    previous.field_texts = None;
    next.field_texts = None;
    previous.field_directions = None;
    next.field_directions = None;
    previous.changed_by = None;
    next.changed_by = None;
    // Custom labels come from answer_words on reads; the stored options compare
    // as before, with their ordinary labels.
    previous.answer_words = None;
    next.answer_words = None;
    previous.decline_does = None;
    next.decline_does = None;
    // The names on a permission card aren't signed and can be looked up anew for
    // a repeated filing. What the person allows are the ids, and those count.
    for grant in [&mut previous.grant, &mut next.grant].into_iter().flatten() {
        grant.set_subject_names(None);
    }
    // Changed text normally gets a new card, so that nobody allows something
    // they haven't read. A card with a sign-in button has no answer that allows
    // something, so its text can follow what the service asks for next, and so
    // can the agent that it names.
    if both_sign_in {
        previous.title.clone_from(&next.title);
        previous.prompt.clone_from(&next.prompt);
        previous.facts.clone_from(&next.facts);
        previous.sign_in.clone_from(&next.sign_in);
        previous.asked_by.clone_from(&next.asked_by);
    }
    // Approvals writes these two itself, so they can only differ between versions of it.
    if previous.kind == "config_plan" && next.kind == "config_plan" {
        previous.prompt.clone_from(&next.prompt);
        previous.target.clone_from(&next.target);
    }
    previous == next
        && (both_sign_in
            || old.subject.agent_id == subject.agent_id
                && old.subject.head_agent_id == subject.head_agent_id)
}

fn save(conn: &Connection, record: &ElicitationRecord) -> Result<()> {
    conn.execute(
        "UPDATE elicitation_records SET record_json=?2,state=?3,expires_at_ms=?4 \
         WHERE elicitation_id=?1",
        params![
            record.elicitation_id,
            serde_json::to_string(record)?,
            record.state.as_str(),
            record.expires_at_ms
        ],
    )?;
    Ok(())
}

fn release_inputs(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("UPDATE elicitation_answers SET sealed_inputs_json=NULL WHERE elicitation_id=?1 AND sealed_inputs_json IS NOT NULL", [id])?;
    Ok(())
}

/// Called only on a pending record inside the inserting/settling transaction.
/// A unique answer id makes an inconsistent double settlement fail and roll back.
/// `at` is the time the outcome counts from, `now_ms` when it is recorded: an
/// expiry counts from its deadline, which can lie far in the past after sleep.
fn terminal(
    conn: &Connection,
    record: &mut ElicitationRecord,
    state: State,
    choice: Option<String>,
    at: i64,
    now_ms: i64,
) -> Result<()> {
    record.state = state;
    record.answered_choice_id = choice;
    record.answered_at_ms = Some(at);
    record.late = record.detached;
    supersede_notices(conn, &record.elicitation_id, &["escalated"])?;
    enqueue_person_notice(
        conn,
        record,
        if state == State::Withdrawn {
            "withdrawn"
        } else {
            "settled"
        },
    )?;
    save(conn, record)?;
    record_settlement(conn, &record.elicitation_id, now_ms)?;
    // The stored daemon-stamped principal, not request.requester_ref or the owner,
    // which also includes session coordinates.
    card_settled::enqueue(conn, &record.elicitation_id, &record.requester, state)?;
    if record.detached {
        // A card settled after its requester stopped holding the call: queue the
        // late answer for the agent's session in this same transaction. The
        // (elicitation_id, purpose) key keeps it to one notice per card.
        if let Some(body) = record.late_answer_notice() {
            conn.execute(
                "INSERT OR IGNORE INTO access_notices(elicitation_id,purpose,body_json) \
                 VALUES (?1,?2,?3)",
                params![record.elicitation_id, LATE_ANSWER_PURPOSE, body],
            )?;
        }
    }
    close_notices(conn, &record.elicitation_id, now_ms)
}

/// Drop the waiting notices that a card's new state has made pointless. A
/// finished notice is never sent again, and it can name commands and paths. So
/// its text goes, and the row stays to keep it from being queued twice.
fn supersede_notices(conn: &Connection, id: &str, purposes: &[&str]) -> Result<()> {
    for purpose in purposes {
        conn.execute(
            "UPDATE access_notices SET status='superseded',body_json='' \
             WHERE elicitation_id=?1 AND status='pending' AND purpose=?2",
            params![id, purpose],
        )?;
    }
    Ok(())
}

/// Mark all notices of a card or permission request that was just closed, so
/// that they are removed `CLOSED_RETENTION_MS` later.
fn close_notices(conn: &Connection, id: &str, now_ms: i64) -> Result<()> {
    conn.execute(
        "UPDATE access_notices SET closed_at_ms=?2 WHERE elicitation_id=?1",
        params![id, now_ms],
    )?;
    Ok(())
}

/// How far this copy of the store has got with one reader of a feed.
struct FeedMark {
    /// The last cursor it was sent with records.
    served: i64,
    /// The highest cursor with which it has come back.
    received: i64,
}

impl FeedMark {
    fn load(conn: &Connection, feed: &str, owner: &str) -> Result<Self> {
        Ok(conn.query_row(
            "SELECT served, received FROM answer_feed_positions \
             WHERE (feed=?1 AND owner=?2) OR (feed='baseline' AND owner='') \
             ORDER BY feed='baseline' LIMIT 1",
            params![feed, owner],
            |row| {
                Ok(Self {
                    served: row.get(0)?,
                    received: row.get(1)?,
                })
            },
        )?)
    }

    /// Any other cursor comes from an empty page or from before a restore, even if
    /// newer settlements have caught up with it. It doesn't prove that the last page
    /// arrived: the reply can have been lost.
    fn limit(&self, cursor: i64) -> i64 {
        if cursor == self.served {
            cursor
        } else {
            cursor.min(self.received)
        }
    }
}

/// The global high-water position, also for an empty page.
fn last_position(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='elicitation_answers'),0)",
        [],
        |row| row.get(0),
    )?)
}

/// A reader above every position comes from before a restore, when the clock was
/// ahead. Many readers refuse a cursor that is smaller than theirs, so the positions
/// go on above it.
fn continue_above(conn: &Connection, since: i64) -> Result<()> {
    // Leaves enough numbers for ever, whatever a faulty caller sends.
    const HIGHEST: i64 = 1 << 52;
    if since >= HIGHEST || since <= last_position(conn)? {
        return Ok(());
    }
    let raised = conn
        .execute(
            "UPDATE sqlite_sequence SET seq=?1 WHERE name='elicitation_answers'",
            [since + 1],
        )
        .and_then(|rows| match rows {
            0 => conn.execute(
                "INSERT INTO sqlite_sequence(name,seq) VALUES ('elicitation_answers',?1)",
                [since + 1],
            ),
            rows => Ok(rows),
        });
    if let Err(error) = raised {
        // The reader still gets its records.
        tracing::warn!(%error, "could not raise the feed positions above a reader's");
    }
    Ok(())
}

/// Give a card that was just closed its time of recording and its position in the
/// answer feeds.
fn record_settlement(conn: &Connection, id: &str, now_ms: i64) -> Result<()> {
    conn.execute(
        "UPDATE elicitation_records SET settled_at_ms=?2 WHERE elicitation_id=?1",
        params![id, now_ms],
    )?;
    conn.execute(
        "INSERT INTO elicitation_answers(cursor,elicitation_id,owner,settled_at_ms) \
         SELECT max(cingulate_number_floor(),COALESCE((SELECT seq FROM sqlite_sequence \
                WHERE name='elicitation_answers'),0)+1),elicitation_id,owner,settled_at_ms \
         FROM elicitation_records WHERE elicitation_id=?1",
        [id],
    )?;
    Ok(())
}

fn expire(conn: &Connection, record: &mut ElicitationRecord, now_ms: i64) -> Result<()> {
    terminal(
        conn,
        record,
        State::Expired,
        None,
        record.expires_at_ms.expect("only deadline cards expire"),
        now_ms,
    )
}

/// Make work due whose stored time lies further ahead than it can have been put
/// off (see `retry_waits`). A computer that also runs another system often starts
/// with a clock that is hours ahead, and the first tries of the day fail then.
fn forget_future_times(conn: &Connection, now_ms: i64) -> Result<()> {
    let latest = now_ms.saturating_add(LONGEST_BACKOFF_MS);
    conn.execute(
        "UPDATE access_notices SET retry_at_ms=0 WHERE status='pending' AND retry_at_ms>?1",
        [latest],
    )?;
    conn.execute(
        "UPDATE grant_card_outbox SET retry_at_ms=0 WHERE state='unpublished' AND retry_at_ms>?1",
        [latest],
    )?;
    // A removal is sent again a day after it was last sent.
    conn.execute(
        "UPDATE grant_revokes SET last_published_at_ms=NULL \
         WHERE confirmed_at_ms IS NULL AND last_published_at_ms>?1",
        [latest],
    )?;
    Ok(())
}

/// Runs in every sweep, so once a second. Each statement has a partial index
/// (migration 37) that holds only the rows it is about; a statement whose
/// condition no longer matches its index reads the whole table instead.
fn prune(conn: &Connection, now_ms: i64, change_log_rows: i64) -> Result<()> {
    forget_future_times(conn, now_ms)?;
    grant_revoke::prune_confirmed(conn, now_ms)?;
    grant_outbox::expire(conn, now_ms)?;
    app_features::prune(conn, now_ms)?;
    conn.execute(
        "UPDATE elicitation_answers SET sealed_inputs_json=NULL WHERE sealed_inputs_json IS NOT NULL AND \
         (settled_at_ms<=?1 OR EXISTS (SELECT 1 FROM elicitation_records AS card \
          WHERE card.elicitation_id=elicitation_answers.elicitation_id \
          AND (card.expires_at_ms<=?2 OR card.state='withdrawn')))",
        params![now_ms.saturating_sub(600_000), now_ms],
    )?;
    let day_old = now_ms.saturating_sub(RETENTION_MS);
    // Only cards that still have their content. SQLite counts a row as written
    // even when the value stays the same, and that count wakes every open watch.
    conn.execute(
        "UPDATE elicitation_records SET record_json=NULL, dedup_key=NULL \
         WHERE settled_at_ms<=?1 AND record_json IS NOT NULL",
        [day_old],
    )?;
    // Tells a session or a phone that a card was closed. After a day the card's
    // content is gone, and nobody could do anything with the notice.
    conn.execute(
        "UPDATE access_notices SET status='undelivered',body_json='' \
         WHERE status='pending' AND closed_at_ms<=?1",
        [day_old],
    )?;
    let closed_before = now_ms.saturating_sub(CLOSED_RETENTION_MS);
    // Deleting history can empty an acknowledged card early. Keep its
    // outcomes tombstone until a day after settlement. Use the small partial
    // index, not the date index that also covers a month of unread answers.
    // Delete answers explicitly: do not rely on foreign key enforcement, which
    // an out-of-band SQLite reader may disable when inspecting this database.
    conn.execute(
        "DELETE FROM elicitation_answers WHERE elicitation_id IN \
         (SELECT elicitation_id FROM elicitation_records INDEXED BY elicitation_acknowledged_empty \
          WHERE acknowledged=1 AND record_json IS NULL AND settled_at_ms<=?2 \
          UNION ALL SELECT elicitation_id FROM elicitation_records WHERE settled_at_ms<=?1)",
        [closed_before, day_old],
    )?;
    conn.execute(
        "DELETE FROM elicitation_records INDEXED BY elicitation_acknowledged_empty \
         WHERE acknowledged=1 AND record_json IS NULL AND settled_at_ms<=?1",
        [day_old],
    )?;
    // Many requesters can't acknowledge: their session has ended, or they only
    // ever read a card by its id.
    conn.execute(
        "DELETE FROM elicitation_records WHERE settled_at_ms<=?1",
        [closed_before],
    )?;
    conn.execute(
        "DELETE FROM access_notices WHERE closed_at_ms<=?1",
        [closed_before],
    )?;
    // Keep the newest change-log rows. Record the compaction boundary before
    // deleting, so a watch cursor inside the deleted range is detected as
    // stale and answered with a reread rather than a replay with gaps. Nothing
    // is written when nothing is due, so a routine sweep does not wake open
    // watches. Rows are counted, because versions have gaps.
    let newest_to_delete: Option<i64> = conn
        .query_row(
            "SELECT version FROM cingulate_changes ORDER BY version DESC LIMIT 1 OFFSET ?1",
            [change_log_rows],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(version) = newest_to_delete {
        conn.execute(
            "UPDATE cingulate_change_log SET pruned_through=?1 \
             WHERE singleton=1 AND pruned_through<?1",
            [version],
        )?;
        conn.execute("DELETE FROM cingulate_changes WHERE version<=?1", [version])?;
    }
    Ok(())
}
