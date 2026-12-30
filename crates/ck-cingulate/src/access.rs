//! Daemon scope liveness is independent of route connectivity: a reconnecting
//! carrier must not make a live head look gone. Notices use a durable outbox and
//! run off the request path so core outages never delay committing an answer.
use std::collections::BTreeSet;

use super::*;
use cingulate_decode::{folder_choice::FolderChoices, validate_note, AccessRequest, SignedThings};
use cingulate_store::{
    AccessAnswer, AccessAnswerSurface, AccessIdentity, AccessMutation, AccessRecord, AnswerAttempt,
    PersonCheck, ScopeIdentity, PREFRONTAL_MODULE,
};
use subc_client_rs::{
    consumer::{CallError, CallOptions, ConsumerOptions, SubcConsumer},
    ModuleHandle,
};
use subc_protocol::{
    error_codes,
    scope::{ScopeKind, ScopeStatus},
    BindIdentity, RouteTarget,
};

#[derive(Debug, Clone)]
pub enum ScopeLife {
    Live(ScopeIdentity),
    Gone,
    Unknown,
}

pub(super) const NAMES_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const FOLDER_CHOICE: &str = "folder-choice";
const ASKER_BATCH_SIZE: usize = 16;
const ASKER_PASS_BUDGET: Duration = Duration::from_secs(1);
const ASKER_PROBE_BUDGET: Duration = Duration::from_millis(250);

/// How often a session is asked about while its card or request is open.
const SESSION_CHECK_MS: i64 = 15_000;

/// The cards and requests whose session was asked about a moment ago. A new one
/// isn't in here, so it is checked with the next tick.
#[derive(Default)]
pub(super) struct RecentlyChecked(HashMap<String, (ScopeIdentity, i64)>);

impl RecentlyChecked {
    pub(super) fn forget_old(&mut self, now: i64) {
        self.0
            .retain(|_, (_, at)| (0..SESSION_CHECK_MS).contains(&now.saturating_sub(*at)));
    }
    pub(super) fn contains(&self, id: &str, scope: &ScopeIdentity) -> bool {
        self.0.get(id).is_some_and(|(checked, _)| checked == scope)
    }
    pub(super) fn add(&mut self, id: &str, scope: &ScopeIdentity, now: i64) {
        self.0.insert(id.to_owned(), (scope.clone(), now));
    }
}

#[derive(Default)]
pub(super) struct Maintenance {
    after: Option<String>,
    head_after: Option<String>,
    retry_at_ms: i64,
    attempts: u32,
    askers: RecentlyChecked,
    heads: RecentlyChecked,
}

#[derive(serde::Serialize)]
struct AccessPhoneNames<'a> {
    subject: Option<&'a str>,
    asker: Option<&'a str>,
}

impl<'a> AccessPhoneNames<'a> {
    fn new(record: &AccessRecord, names: &'a BTreeMap<String, String>) -> Self {
        if record.quick_session() {
            return Self {
                subject: None,
                asker: None,
            };
        }
        Self {
            subject: names
                .get(access_phone_subject_id(record))
                .map(String::as_str),
            asker: access_phone_asker_id(record)
                .and_then(|id| names.get(id))
                .map(String::as_str),
        }
    }
}

#[derive(Default)]
pub(super) struct PendingAccessNames {
    pub(super) by_agent: BTreeMap<String, String>,
    revision: i64,
    suffix: String,
}

impl PendingAccessNames {
    fn open(store: &ConsentStore) -> Result<Vec<AccessRecord>, cingulate_store::Error> {
        let mut open = store.access_pending()?;
        open.retain(|record| record.state == "pending:user");
        Ok(open)
    }

    // Keep the existing revision format: names grouped by the cards showing them.
    fn suffix(open: &[AccessRecord], names: &BTreeMap<String, String>) -> String {
        let known: BTreeMap<_, _> = open
            .iter()
            .filter_map(|record| {
                let pair = AccessPhoneNames::new(record, names);
                (pair.subject.is_some() || pair.asker.is_some())
                    .then_some((&record.elicitation_id, pair))
            })
            .collect();
        if known.is_empty() {
            return String::new();
        }
        format!(
            ":ask-names:{:x}",
            Sha256::digest(serde_json::to_vec(&known).expect("names serialization"))
        )
    }

    pub(super) fn append_revision(
        &self,
        store: &ConsentStore,
        current: i64,
        revision: &mut String,
    ) -> Result<(), Refusal> {
        // A shared folder can have a different asker by the time the names arrive.
        // Only a change during the lookup calls for reading the requests again.
        if !self.by_agent.is_empty() && current != self.revision {
            let open = Self::open(store).map_err(store_error)?;
            revision.push_str(&Self::suffix(&open, &self.by_agent));
        } else {
            revision.push_str(&self.suffix);
        }
        Ok(())
    }
}

/// The agents whose names the request's card shows.
fn access_named_agents(record: &AccessRecord) -> BTreeSet<String> {
    if record.quick_session() {
        return BTreeSet::new();
    }
    std::iter::once(access_phone_subject_id(record))
        .chain(access_phone_asker_id(record))
        .map(str::to_owned)
        .collect()
}

/// Worker cards are grouped under their lead agent. The question uses the
/// worker's name when it is known.
fn access_phone_asker_id(record: &AccessRecord) -> Option<&str> {
    let asker = record.identity.asker.agent_id.as_deref();
    asker.filter(|id| {
        !id.is_empty() && matches!(record.request, AccessRequest::ToolPermission { .. })
    })
}

fn access_phone_subject_id(record: &AccessRecord) -> &str {
    record
        .identity
        .head
        .as_ref()
        .unwrap_or(&record.identity.asker)
        .agent_id
        .as_deref()
        .unwrap_or_default()
}
#[derive(Debug, Clone)]
pub enum NoticeResult {
    Delivered,
    /// Core refused this notice for good.
    Refused(String),
    /// Core answered this notice with another error. Only this notice waits.
    Failed(String),
    /// Nobody answered. The other notices wouldn't get through either.
    Transport(String),
}

/// Whether nobody answered a call to core, so that the next notice would fail
/// the same way. Of the client's errors only `Module` can be an answer:
///
/// - `NotSent`: no connection, or `route.open` was refused, for example with
///   `unknown_module` (not installed), `target_unavailable` (stopped),
///   `module_warming`, `module_reloading` or `module_timeout`.
/// - `OutcomeUnknown`: the reply didn't come in time, or the connection or the
///   route ended while waiting for it.
/// - `RouteDead`, `StaleRouteHandle`, `DaemonTooOld`: the route or the service
///   can't be used. The capability and subscription errors can't happen here.
///
/// The service itself can answer on core's route, and such an error arrives as
/// `Module` too. Its codes are the ones listed below.
fn nobody_answered(error: &CallError) -> bool {
    let CallError::Module(body) = error else {
        return true;
    };
    matches!(
        body.code.as_str(),
        error_codes::MODULE_RELOADING
            | error_codes::MODULE_WARMING
            | error_codes::MODULE_TIMEOUT
            | error_codes::MODULE_REMOVED
            | error_codes::UNKNOWN_MODULE
            | error_codes::TARGET_UNAVAILABLE
            | error_codes::UNKNOWN_CHANNEL
            | error_codes::STALE_ROUTE_EPOCH
            | error_codes::ROUTE_BUSY
    )
}

/// Delivery of the notice outbox. Core is one receiver: when it doesn't answer,
/// all notices wait together instead of trying again one by one.
#[derive(Default)]
pub(super) struct NoticeDelivery {
    /// Held by the one pass that may run at a time.
    pass: Mutex<()>,
    /// A notice may be waiting. A pass that is running sees this before it ends,
    /// so nobody has to queue behind it.
    requested: AtomicBool,
    /// Passes in a row that ended because nobody answered. Only a pass writes
    /// this and the next field.
    failures: AtomicU32,
    retry_at_ms: AtomicI64,
}

impl NoticeDelivery {
    /// Whether every notice has to wait because core didn't answer the last one.
    pub(super) fn waits(&self, now: i64) -> bool {
        cingulate_store::retry_waits(self.retry_at_ms.load(Ordering::Acquire), now)
    }

    /// Returns whether this is the first failure of an outage.
    fn failed(&self, now: i64) -> bool {
        let failures = self.failures.load(Ordering::Relaxed);
        let delay = cingulate_store::maintenance_backoff_ms(failures);
        self.failures
            .store(failures.saturating_add(1), Ordering::Relaxed);
        self.retry_at_ms
            .store(now.saturating_add(delay), Ordering::Release);
        failures == 0
    }

    /// Returns whether this answer ends an outage.
    fn answered(&self) -> bool {
        self.retry_at_ms.store(0, Ordering::Release);
        self.failures.swap(0, Ordering::Relaxed) > 0
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayIdentity {
    agent_id: String,
    scope_ref: String,
    scope_epoch: u64,
}
#[async_trait]
pub trait AccessRuntime: Send + Sync {
    async fn describe(&self, scope: &ScopeIdentity) -> Result<ScopeLife, String>;
    /// Describe the requesting session itself, which may be a worker scope.
    /// Permission supervision instead requires its parent to be a ScopeKind::Head.
    async fn describe_asker(&self, scope: &ScopeIdentity) -> Result<ScopeLife, String> {
        self.describe(scope).await
    }
    async fn notice(&self, body: Value) -> NoticeResult;
    /// Send a body already serialized as JSON. The delivery loop calls this
    /// with the queued bytes so pinned key order reaches core unchanged; the
    /// default parses them and calls `notice`.
    async fn notice_json(&self, body: &str) -> NoticeResult {
        match serde_json::from_str(body) {
            Ok(body) => self.notice(body).await,
            Err(_) => NoticeResult::Refused("invalid_params".into()),
        }
    }
    fn is_macos(&self) -> bool {
        cfg!(target_os = "macos")
    }
    /// Ask the daemon for the module's settings once more. Returns false if the
    /// question can't be sent; the answer arrives at the settings hooks.
    fn reread_settings(&self) -> bool {
        false
    }
    /// During a restart: tell the daemon that no call is left that has to finish.
    async fn ready_to_stop(&self) -> Result<(), String> {
        Ok(())
    }
}
pub(super) struct UnavailableAccessRuntime;
#[async_trait]
impl AccessRuntime for UnavailableAccessRuntime {
    async fn describe(&self, _: &ScopeIdentity) -> Result<ScopeLife, String> {
        Err("daemon scope.describe unavailable".into())
    }
    async fn notice(&self, _: Value) -> NoticeResult {
        NoticeResult::Transport("core unavailable".into())
    }
}
pub struct DaemonAccessRuntime {
    module: ModuleHandle,
    consumer: Mutex<Option<Arc<SubcConsumer>>>,
}
impl DaemonAccessRuntime {
    pub fn new(module: ModuleHandle) -> Self {
        Self {
            module,
            consumer: Mutex::new(None),
        }
    }

    /// Use an already-connected consumer for the module's daemon. Embedders can
    /// supply an isolated connection without changing process-wide discovery.
    pub fn with_consumer(module: ModuleHandle, consumer: SubcConsumer) -> Self {
        Self {
            module,
            consumer: Mutex::new(Some(Arc::new(consumer))),
        }
    }

    pub(super) async fn consumer(&self) -> Result<Arc<SubcConsumer>, String> {
        let mut consumer = self.consumer.lock().await;
        if consumer.is_none() {
            *consumer = Some(Arc::new(
                SubcConsumer::connect_default(ConsumerOptions::default())
                    .await
                    .map_err(|error| error.to_string())?,
            ));
        }
        Ok(consumer.as_ref().expect("connected consumer").clone())
    }
    async fn describe_scope(
        &self,
        scope: &ScopeIdentity,
        require_head: bool,
    ) -> Result<ScopeLife, String> {
        let reply = self
            .module
            .scope_describe(
                Principal::Reserved {
                    module_id: "prefrontal".into(),
                },
                scope.scope_ref.clone(),
            )
            .await
            .map_err(|e| e.to_string())?;
        match reply.status {
            ScopeStatus::Live => {
                let stamp = reply.scope.ok_or("scope.describe omitted live stamp")?;
                if stamp.scope_epoch != scope.scope_epoch
                    || (require_head && stamp.kind != ScopeKind::Head)
                {
                    return Ok(ScopeLife::Gone);
                }
                Ok(ScopeLife::Live(ScopeIdentity {
                    scope_ref: stamp.scope_ref,
                    scope_epoch: stamp.scope_epoch,
                    agent_id: stamp.attributes.agent_id,
                }))
            }
            ScopeStatus::Ended => Ok(ScopeLife::Gone),
            ScopeStatus::NotLive if reply.owner_synced || !reply.owner_configured => {
                Ok(ScopeLife::Gone)
            }
            ScopeStatus::NotLive => Ok(ScopeLife::Unknown),
        }
    }
}
#[async_trait]
impl AccessRuntime for DaemonAccessRuntime {
    fn reread_settings(&self) -> bool {
        self.module.refresh_config()
    }
    async fn ready_to_stop(&self) -> Result<(), String> {
        self.module.drain_ready().await.map_err(|e| e.to_string())
    }
    async fn describe(&self, scope: &ScopeIdentity) -> Result<ScopeLife, String> {
        self.describe_scope(scope, true).await
    }
    async fn describe_asker(&self, scope: &ScopeIdentity) -> Result<ScopeLife, String> {
        self.describe_scope(scope, false).await
    }
    async fn notice(&self, body: Value) -> NoticeResult {
        self.notice_json(&body.to_string()).await
    }
    async fn notice_json(&self, body: &str) -> NoticeResult {
        if serde_json::from_str::<serde::de::IgnoredAny>(body).is_err() {
            return NoticeResult::Refused("invalid_params".into());
        }
        // Splice the queued body in verbatim: re-encoding it as a JSON value
        // would sort its keys, and the late-answer notice's key order is fixed
        // by the files in test-vectors/consent-late-answer-v1/.
        let request = format!(r#"{{"method":"session.notice","params":{body}}}"#);
        let consumer = match self.consumer().await {
            Ok(client) => client,
            Err(error) => return NoticeResult::Transport(error),
        };
        let reply = consumer
            .call(
                RouteTarget::ManagementSurface {
                    module_id: "prefrontal".into(),
                },
                BindIdentity::new("cingulate", "permission-notices"),
                request.into_bytes(),
                CallOptions {
                    timeout: Duration::from_secs(5),
                    route_retry_deadline: Duration::from_secs(5),
                    ..Default::default()
                },
            )
            .await;
        match reply {
            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) if value.get("result").unwrap_or(&value)["ok"] == true => {
                    NoticeResult::Delivered
                }
                _ => NoticeResult::Failed("unreadable_reply".into()),
            },
            Err(CallError::Module(error))
                if matches!(
                    error.code.as_str(),
                    "unknown_session"
                        | "session_not_live"
                        | "unauthorized_caller"
                        | "invalid_params"
                ) =>
            {
                NoticeResult::Refused(error.code)
            }
            Err(error) if nobody_answered(&error) => NoticeResult::Transport(error.to_string()),
            Err(error) => NoticeResult::Failed(error.code().unwrap_or("unknown").to_owned()),
        }
    }
}
impl Handler {
    pub fn set_access_runtime(&self, runtime: Arc<dyn AccessRuntime>) {
        *self
            .inner
            .access_runtime
            .lock()
            .expect("access runtime lock") = runtime;
    }
    pub(super) fn access_runtime(&self) -> Arc<dyn AccessRuntime> {
        self.inner
            .access_runtime
            .lock()
            .expect("access runtime lock")
            .clone()
    }
    pub(super) async fn worker_head(
        &self,
        scope: &subc_protocol::scope::ScopeStamp,
    ) -> Result<ScopeIdentity, Refusal> {
        let parent = scope
            .parent
            .as_ref()
            .filter(|p| p.owner == scope.owner)
            .ok_or_else(|| Refusal::new("access_no_head", "worker has no stamped parent head"))?;
        let target = ScopeIdentity {
            scope_ref: parent.scope_ref.clone(),
            scope_epoch: parent.scope_epoch,
            agent_id: None,
        };
        match self.access_runtime().describe(&target).await {
            Ok(ScopeLife::Live(head)) => Ok(head),
            Ok(ScopeLife::Gone) => Err(Refusal::new(
                "access_no_head",
                "stamped parent head is not live",
            )),
            Ok(ScopeLife::Unknown) | Err(_) => Err(Refusal::new(
                "access_unavailable",
                "parent head liveness is unavailable",
            )),
        }
    }

    async fn access_identity(
        &self,
        stamp: &Stamp,
        request: &AccessRequest,
    ) -> Result<AccessIdentity, Refusal> {
        let scope = stamp.scope.as_ref().ok_or_else(|| {
            Refusal::new(
                "access_not_alfonso",
                "ask requires a daemon-stamped scope owned by reserved:prefrontal",
            )
        })?;
        if !matches!(&scope.owner, Principal::Reserved { module_id } if module_id == PREFRONTAL_MODULE)
        {
            return Err(Refusal::new(
                "access_not_alfonso",
                format!("scope owner {:?} is not reserved:prefrontal", scope.owner),
            ));
        }
        let head = if scope.kind == ScopeKind::Worker {
            Some(self.worker_head(scope).await?)
        } else {
            None
        };
        if !request.informational() && ((head.is_some()) != request.head_policy().is_some()) {
            return Err(invalid("head_policy is required on worker asks only"));
        }
        if request.informational() && !self.access_runtime().is_macos() {
            return Err(Refusal::new(
                "access_macos_only",
                "macos_permission is refused on this platform",
            ));
        }
        let kind = match scope.kind {
            ScopeKind::Head => "head",
            ScopeKind::Worker => "worker",
            ScopeKind::Ephemeral => "ephemeral",
            _ => return Err(stamp.refuse()),
        };
        let project = async {
            let id = scope.project_id.as_deref()?;
            let name = self.inner.options.resolver.project_name(id).await;
            Some(name.unwrap_or_else(|| id.to_owned()))
        };
        let worker_title = async {
            head.as_ref()?;
            self.worker_title(&scope.scope_ref).await
        };
        // Both are only for display, so they share one wait.
        let (project, worker_title) = tokio::join!(project, worker_title);
        Ok(AccessIdentity {
            principal: stamp.label().into(),
            scope_owner: Some(Stamp::from_principal(Some(&scope.owner)).label().into()),
            asker: ScopeIdentity {
                scope_ref: scope.scope_ref.clone(),
                scope_epoch: scope.scope_epoch,
                agent_id: scope.attributes.agent_id.clone(),
            },
            scope_kind: kind.into(),
            harness: stamp.harness.clone(),
            head,
            project,
            worker_title,
        })
    }
    pub(super) async fn agent_names(
        &self,
        ids: BTreeSet<String>,
        deadline: tokio::time::Instant,
    ) -> BTreeMap<String, String> {
        let resolver = self.inner.options.resolver.as_ref();
        let names = identity::resolve_names(resolver, ids.clone(), deadline).await;
        self.complete_names(ids, names)
    }

    pub(super) async fn pending_access_names(
        &self,
        method: &str,
        deadline: tokio::time::Instant,
    ) -> Result<PendingAccessNames, Refusal> {
        if method != "consent.list_pending" {
            return Ok(PendingAccessNames::default());
        }
        let (open, revision) = self
            .with_store(|store| {
                let open = PendingAccessNames::open(store)?;
                let revision = if open.is_empty() {
                    0
                } else {
                    store.pending_revision()?
                };
                Ok((open, revision))
            })
            .await?;
        let agents = open.iter().flat_map(access_named_agents).collect();
        let by_agent = self.agent_names(agents, deadline).await;
        let suffix = PendingAccessNames::suffix(&open, &by_agent);
        Ok(PendingAccessNames {
            by_agent,
            revision,
            suffix,
        })
    }

    pub(super) fn access_phone_wire(
        record: &AccessRecord,
        block: Option<i64>,
        names: &BTreeMap<String, String>,
        folder_choice: bool,
    ) -> Value {
        let names = AccessPhoneNames::new(record, names);
        let mut value =
            record.phone_wire_with_features(block, names.asker, names.subject, folder_choice);
        if let Some(name) = requester_name(&record.identity.principal) {
            value["requesterName"] = json!(name);
        }
        value
    }

    pub(super) async fn access_wire(
        &self,
        record: &AccessRecord,
        phone: bool,
        block: Option<i64>,
        folder_choice: bool,
    ) -> Value {
        if phone {
            let names = self
                .agent_names(access_named_agents(record), name_deadline())
                .await;
            Self::access_phone_wire(record, block, &names, folder_choice)
        } else {
            record.wire(false, block)
        }
    }

    pub(super) async fn access_dispatch(
        &self,
        stamp: &Stamp,
        method: &str,
        params: &Value,
        confirm_card: impl std::future::Future<Output = bool> + Send,
    ) -> Option<Reply> {
        let new_kind = matches!(
            params.get("kind").and_then(Value::as_str),
            Some("tool_permission" | "macos_permission")
        );
        let operator_surface = stamp.operator_surface;
        let id = if operator_surface {
            params.get("elicitationId")
        } else {
            params
                .get("elicitation_id")
                .or_else(|| params.get("elicitationId"))
        }
        .and_then(Value::as_str);
        let access_id = id.is_some_and(|id| id.starts_with("acc_"));
        if method == "consent.request" && new_kind {
            return Some(
                async {
                    let kind = params
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if !stamp.admits_kind(kind) {
                        return Err(stamp.refuse());
                    }
                    let scope = stamp.scope.as_ref().ok_or_else(|| {
                        Refusal::new("access_not_alfonso", "ask requires a daemon-stamped scope")
                    })?;
                    if !matches!(&scope.owner, Principal::Reserved { module_id } if module_id == PREFRONTAL_MODULE)
                    {
                        return Err(Refusal::new(
                            "access_not_alfonso",
                            "scope is not owned by reserved:prefrontal",
                        ));
                    }
                    let mut body = params.clone();
                    let home = self.inner.options.home.as_deref();
                    let choices = FolderChoices::take(
                        &mut body,
                        scope.kind == ScopeKind::Head && scope.attributes.agent_id.is_some(),
                        home,
                    )?;
                    if scope.kind == ScopeKind::Worker && scope.parent.is_none() {
                        return Err(Refusal::new(
                            "access_no_head",
                            "worker has no stamped parent head",
                        ));
                    }
                    let request = AccessRequest::decode(body)?;
                    // Recover the original record before asking the daemon whether
                    // the worker's supervising session still exists. Its ending must
                    // not prevent a restarted requester from recovering a settled answer.
                    if let Some(mutation) = self
                        .with_store(|store| store.access_replay(stamp.label(), &request, &choices))
                        .await?
                    {
                        self.access_changed(&mutation);
                        return Ok(json!({"elicitation_id":mutation.record.elicitation_id}));
                    }
                    let identity = self.access_identity(stamp, &request).await?;
                    let mutation = self
                        .with_store(|store| {
                            store.access_create(
                                identity,
                                request,
                                home,
                                choices,
                                self.inner.options.clock.now_ms(),
                            )
                        })
                        .await?;
                    self.access_changed(&mutation);
                    Ok(json!({"elicitation_id":mutation.record.elicitation_id}))
                }
                .await,
            );
        }
        if !access_id {
            return None;
        }
        let id = id.expect("access id");
        Some(
            async {
                let folder_choice = operator_surface
                    && matches!(method, "consent.get" | "consent.answer")
                    && checked_feature_declared(params, FOLDER_CHOICE).unwrap_or(false);
                match method {
                    "consent.answer" => {
                        let surface = if operator_surface {
                            "user"
                        } else if stamp.label() == PREFRONTAL_PRINCIPAL {
                            "head"
                        } else {
                            "unauthorized"
                        };
                        if surface == "unauthorized" {
                            return Err(Refusal::new(
                                "elicitation_operator_required",
                                "answer requires an operator route or core relay",
                            ));
                        }
                        if params.get("selections").is_some() || params.get("picksDigest").is_some()
                        {
                            // Permission asks never take picks. Reject before recording an attempt.
                            let Some(record) =
                                self.with_store(|store| store.access_get(id)).await?
                            else {
                                return Ok(json!({"ok":false,"code":"not_found"}));
                            };
                            if operator_surface && !record.reached_user() {
                                return Ok(json!({"ok":false,"code":"access_wrong_leg"}));
                            }
                            let code = if record.pending() {
                                "elicitation_invalid_choice"
                            } else {
                                "conflict"
                            };
                            let value = self
                                .access_wire(
                                    &record,
                                    operator_surface,
                                    self.block_until(id),
                                    folder_choice,
                                )
                                .await;
                            return Ok(json!({"ok":false,"code":code,"elicitation":value}));
                        }
                        let parsed = (|| -> Result<AccessAnswer, Refusal> {
                            // Nothing on a permission ask is signed.
                            SignedThings::default().check_list_member(params)?;
                            let answer_key = if surface == "head" {
                                "answer"
                            } else {
                                "choiceId"
                            };
                            let answer = text(params, answer_key)?.to_owned();
                            let note = params
                                .get("note")
                                .filter(|v| !v.is_null())
                                .map(|v| {
                                    v.as_str().ok_or_else(|| {
                                        invalid("note must be a string").reason("param_type")
                                    })
                                })
                                .transpose()?
                                .map(str::to_owned);
                            if let Some(note) = &note {
                                validate_note(note, true)?;
                            }
                            let by = if surface == "head" {
                                let by: RelayIdentity = serde_json::from_value(
                                    params.get("answered_by").cloned().ok_or_else(|| {
                                        invalid("answered_by is required").reason("param_type")
                                    })?,
                                )
                                .map_err(|_| {
                                    invalid("answered_by must be a scope identity")
                                        .reason("param_type")
                                })?;
                                if by.agent_id.trim().is_empty() {
                                    return Err(invalid("answered_by.agent_id must be nonblank")
                                        .reason("param_type"));
                                }
                                Some(ScopeIdentity {
                                    scope_ref: by.scope_ref,
                                    scope_epoch: by.scope_epoch,
                                    agent_id: Some(by.agent_id),
                                })
                            } else {
                                None
                            };
                            Ok(AccessAnswer {
                                via: stamp.operator_app.as_ref().map(|_| "operator_app".into()),
                                surface: surface.into(),
                                principal: stamp.label().into(),
                                answer,
                                note,
                                answered_by: by,
                            })
                        })();
                        let answer = match parsed {
                            Ok(answer) => answer,
                            Err(error) => {
                                self.with_store(|store| {
                                    store.access_rejected_attempt(
                                        id,
                                        AnswerAttempt {
                                            via: stamp
                                                .operator_app
                                                .as_ref()
                                                .map(|_| "operator_app".into()),
                                            device: stamp.answering_device().map(str::to_owned),
                                            params_bytes: Some(
                                                serde_json::to_vec(params)
                                                    .expect("params serialization")
                                                    .len(),
                                            ),
                                            surface: surface.into(),
                                            principal: stamp.label().into(),
                                            at_ms: self.inner.options.clock.now_ms(),
                                            answer: String::new(),
                                            note: None,
                                            answered_by: None,
                                            result: error.code.into(),
                                        },
                                    )
                                })
                                .await?;
                                return Err(error);
                            }
                        };
                        let paired_app = stamp.paired_app_device().is_some();
                        let presence_card = if surface == "user"
                            && (stamp.is_alfonso_desktop() || paired_app)
                            && AccessRecord::grant_choice_id(&answer.answer)
                        {
                            self.with_store(|store| store.access_get(id))
                                .await?
                                .filter(|record| {
                                    record.state == "pending:user"
                                        && !record.request.informational()
                                        && !record
                                            .user_choice_not_offered(&answer.answer, folder_choice)
                                        && record.requires_presence()
                                })
                        } else {
                            None
                        };
                        let check = if surface != "user" {
                            PersonCheck::NotAsked
                        } else if presence_card.is_some() {
                            // The text of an ask never changes while it waits, and the
                            // answer below checks again that it still waits. The check
                            // points at the card on every desktop, because the card's
                            // title says only who asks.
                            PersonCheck::of(confirm_card.await)
                        } else if stamp.verified_phone_presence(params) {
                            PersonCheck::Passed
                        } else {
                            PersonCheck::NotAsked
                        };
                        let mutation = self
                            .with_store(|store| {
                                store.access_answer_with_presence(
                                    id,
                                    answer,
                                    stamp.answering_device(),
                                    AccessAnswerSurface {
                                        operator: operator_surface,
                                        folder_choice,
                                    },
                                    check,
                                    self.inner.options.clock.now_ms(),
                                )
                            })
                            .await?;
                        let Some(mutation) = mutation else {
                            return Ok(json!({"ok":false,"code":"not_found"}));
                        };
                        self.access_changed(&mutation);
                        if operator_surface && mutation.record.state == "pending:head" {
                            return Ok(json!({"ok":false,"code":"access_wrong_leg"}));
                        }
                        let value = self
                            .access_wire(
                                &mutation.record,
                                operator_surface,
                                self.block_until(id),
                                folder_choice,
                            )
                            .await;
                        if let Some(code) = &mutation.code {
                            Ok(json!({"ok":false,"code":code,"elicitation":value}))
                        } else {
                            Ok(json!({"ok":true,"alreadyAnswered":false,"elicitation":value}))
                        }
                    }
                    "consent.get" | "consent.await" | "consent.withdraw" | "consent.detach" => {
                        if !operator_surface {
                            stamp.authorize_owner()?;
                        }
                        let record = self
                            .with_store(|store| store.access_get(id))
                            .await?
                            .ok_or_else(|| {
                                Refusal::new("elicitation_not_found", "ask not found")
                            })?;
                        if operator_surface {
                            if method != "consent.get" || !record.reached_user() {
                                return Err(Refusal::new(
                                    "elicitation_not_found",
                                    "ask is not on the user surface",
                                ));
                            }
                        } else if stamp.label() != record.identity.principal
                            && (method != "consent.withdraw" || !record.can_withdraw(stamp.label()))
                        {
                            return Err(Refusal::new(
                                "elicitation_not_owner",
                                "ask has no matching principal",
                            ));
                        }
                        if method == "consent.withdraw" && params.get("reason").is_some() {
                            return Err(invalid(
                                "reason access_added requires a card with sign_in",
                            ));
                        }
                        match method {
                            // Detach applies only to cards whose `kind` is
                            // `consent`. A permission ask already reaches its
                            // agent through its own session notices (user_ask,
                            // settled, withdrawn), so it has no late-answer mark.
                            "consent.detach" => Err(Refusal::new(
                                "elicitation_requester_refused",
                                "consent.detach is admitted only for kind consent",
                            )),
                            "consent.withdraw" => {
                                let mutation = self
                                    .with_store(|store| {
                                        store.access_withdraw(
                                            stamp.label(),
                                            id,
                                            self.inner.options.clock.now_ms(),
                                        )
                                    })
                                    .await?;
                                self.access_changed(&mutation);
                                // An ask that was already answered comes back
                                // unchanged, as consent.get shows it.
                                Ok(mutation.record.requester_read_wire(None))
                            }
                            "consent.await" if record.request.informational() => Err(Refusal::new(
                                "access_informational",
                                "macos_permission has no waiting call",
                            )),
                            "consent.await" => {
                                self.await_access(id, integer(params, "timeout_ms")?.min(120_000))
                                    .await
                            }
                            _ if operator_surface => Ok(self
                                .access_wire(
                                    &record,
                                    operator_surface,
                                    self.block_until(id),
                                    folder_choice,
                                )
                                .await),
                            _ => Ok(record.requester_read_wire(self.block_until(id))),
                        }
                    }
                    _ => Err(Refusal::new(
                        "elicitation_invalid_request",
                        "operation is not supported for permission asks",
                    )
                    .reason("operation_unsupported")),
                }
            }
            .await,
        )
    }
    fn access_changed(&self, mutation: &AccessMutation) {
        if !mutation.changed {
            return;
        }
        self.wake(&mutation.record.elicitation_id);
        self.spawn_notice_delivery();
    }
    pub(super) fn spawn_notice_delivery(&self) {
        let handler = self.clone();
        tokio::spawn(async move {
            let delivery = &handler.inner.notice_delivery;
            delivery.requested.store(true, Ordering::Release);
            while delivery.requested.load(Ordering::Acquire) {
                let Ok(_pass) = delivery.pass.try_lock() else {
                    return;
                };
                if let Err(error) = handler.deliver_requested_notices().await {
                    tracing::warn!(%error, "notice delivery failed");
                    return;
                }
            }
        });
    }

    /// Deliver what is due and wait for the end, after a pass that is running.
    pub async fn deliver_access_notices(&self) -> Result<(), Refusal> {
        let delivery = &self.inner.notice_delivery;
        let _pass = delivery.pass.lock().await;
        delivery.requested.store(true, Ordering::Release);
        self.deliver_requested_notices().await
    }

    async fn deliver_requested_notices(&self) -> Result<(), Refusal> {
        let requested = &self.inner.notice_delivery.requested;
        while requested.swap(false, Ordering::AcqRel) {
            self.deliver_due_notices().await?;
        }
        Ok(())
    }

    async fn deliver_due_notices(&self) -> Result<(), Refusal> {
        let delivery = &self.inner.notice_delivery;
        let clock = &self.inner.options.clock;
        let now = clock.now_ms();
        if delivery.waits(now) {
            return Ok(());
        }
        for notice in self.with_store(|store| store.access_notices(now)).await? {
            let Some(body) = self
                .with_store(|store| store.access_notice_body(&notice))
                .await?
            else {
                continue;
            };
            let result = self.access_runtime().notice_json(&body).await;
            let code = match &result {
                NoticeResult::Delivered => "ok",
                NoticeResult::Refused(code) => {
                    tracing::warn!(%code, purpose=%notice.purpose, "core refused permission notice");
                    code.as_str()
                }
                NoticeResult::Failed(code) => {
                    // Tried again up to once a minute for a day or longer, so
                    // only the first time is worth a line.
                    if !notice.failed_before {
                        tracing::warn!(%code, purpose=%notice.purpose, "core couldn't handle a notice; delivery of this notice will retry");
                    }
                    "failed"
                }
                NoticeResult::Transport(_) => "transport",
            };
            let record = self
                .with_store(|store| {
                    store.access_notice_result(&notice, &body, code, clock.now_ms())
                })
                .await?;
            if let Some(record) = record {
                self.wake(&record.elicitation_id);
            }
            if let NoticeResult::Transport(error) = &result {
                if delivery.failed(clock.now_ms()) {
                    tracing::warn!(%error, "core doesn't answer; notices wait and delivery will retry");
                }
                return Ok(());
            }
            if delivery.answered() {
                tracing::info!("core answers again; delivering the waiting notices");
            }
        }
        Ok(())
    }
    pub(super) async fn access_maintenance(&self) -> Result<(), Refusal> {
        // Manual ticks share the cursor and retry delay with the timer.
        if let Ok(mut state) = self.inner.access_maintenance.try_lock() {
            self.access_head_maintenance(&mut state).await?;
            self.access_asker_maintenance(&mut state).await?;
        }
        // Not awaited: core can take seconds to answer, and the next tick has
        // to expire cards and look for ended sessions meanwhile.
        self.spawn_pending_notices().await;
        Ok(())
    }

    async fn access_head_maintenance(&self, state: &mut Maintenance) -> Result<(), Refusal> {
        let now = self.inner.options.clock.now_ms();
        state.heads.forget_old(now);
        let page = self
            .with_store(|store| {
                store.access_pending_page(state.head_after.as_deref(), ASKER_BATCH_SIZE, true)
            })
            .await?;
        let deadline = tokio::time::Instant::now() + ASKER_PASS_BUDGET;
        for record in page.records {
            let Some(head) = &record.identity.head else {
                continue;
            };
            if state.heads.contains(&record.elicitation_id, head) {
                state.head_after = Some(record.elicitation_id);
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            let life = tokio::time::timeout(
                remaining.min(ASKER_PROBE_BUDGET),
                self.access_runtime().describe(head),
            )
            .await;
            state.heads.add(&record.elicitation_id, head, now);
            if matches!(life, Ok(Ok(ScopeLife::Gone))) {
                if let Some(record) = self
                    .with_store(|store| {
                        store.access_head_gone(
                            &record.elicitation_id,
                            self.inner.options.clock.now_ms(),
                        )
                    })
                    .await?
                {
                    self.wake(&record.elicitation_id);
                }
            }
            state.head_after = Some(record.elicitation_id);
        }
        state.head_after = page.after;
        Ok(())
    }

    async fn access_asker_maintenance(&self, state: &mut Maintenance) -> Result<(), Refusal> {
        let now = self.inner.options.clock.now_ms();
        if cingulate_store::retry_waits(state.retry_at_ms, now) {
            return Ok(());
        }
        state.askers.forget_old(now);
        let page = self
            .with_store(|store| {
                store.access_pending_page(state.after.as_deref(), ASKER_BATCH_SIZE, false)
            })
            .await?;
        let deadline = tokio::time::Instant::now() + ASKER_PASS_BUDGET;
        let mut unavailable = false;
        let mut asked = false;
        let mut interrupted = false;
        for record in page.records {
            let asker = &record.identity.asker;
            if state.askers.contains(&record.elicitation_id, asker) {
                state.after = Some(record.elicitation_id);
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                interrupted = true;
                break;
            }
            let life = tokio::time::timeout(
                remaining.min(ASKER_PROBE_BUDGET),
                self.access_runtime().describe_asker(asker),
            )
            .await;
            asked = true;
            match life {
                Ok(Ok(ScopeLife::Gone)) => {
                    if let Some(mutation) = self
                        .with_store(|store| {
                            store.access_asker_gone(
                                &record.elicitation_id,
                                asker,
                                self.inner.options.clock.now_ms(),
                            )
                        })
                        .await?
                    {
                        self.access_changed(&mutation);
                    }
                }
                Ok(Ok(ScopeLife::Live(_))) => state.askers.add(&record.elicitation_id, asker, now),
                // Not a check: the growing delay below decides about the next one.
                Ok(Ok(ScopeLife::Unknown)) | Ok(Err(_)) | Err(_) => unavailable = true,
            }
            state.after = Some(record.elicitation_id);
        }
        if !interrupted {
            state.after = page.after;
        }
        if unavailable {
            state.retry_at_ms =
                now.saturating_add(cingulate_store::maintenance_backoff_ms(state.attempts));
            state.attempts = state.attempts.saturating_add(1);
        } else if asked {
            state.attempts = 0;
            state.retry_at_ms = now;
        }
        Ok(())
    }
    async fn await_access(&self, id: &str, timeout: i64) -> Reply {
        let deadline = self.inner.options.clock.now_ms().saturating_add(timeout);
        let wait = BoundedWait::new(timeout);
        let (sender, mut receiver) = watch::channel(());
        let registration = {
            let mut waiters = self.inner.waiters.lock().expect("waiter lock");
            let token = waiters.next;
            waiters.next = token.checked_add(1).expect("waiter token exhaustion");
            waiters.cards.entry(id.into()).or_default().insert(
                token,
                Waiter {
                    deadline,
                    wake: sender,
                },
            );
            Registration {
                inner: self.inner.clone(),
                id: id.into(),
                token,
            }
        };
        if let Some(hook) = &self.inner.options.await_hook {
            hook.after_register(self, id).await;
        }
        loop {
            receiver.borrow_and_update();
            let record = self
                .with_store(|store| store.access_get(id))
                .await?
                .ok_or_else(|| Refusal::new("elicitation_not_found", "ask not found"))?;
            if !record.pending() || self.inner.options.clock.now_ms() >= deadline || wait.is_over()
            {
                drop(registration);
                return Ok(record.requester_read_wire(None));
            }
            tokio::select! {
                _ = receiver.changed() => {},
                _ = self.inner.options.clock.sleep_until(deadline) => {},
                _ = wait.end() => {},
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_protocol::ErrorBody;

    #[tokio::test]
    async fn a_numbered_folder_needs_and_accepts_desktop_verification() {
        use subc_protocol::scope::{ScopeAttributes, ScopeStamp};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let handler = Handler::new(Options {
            data_home: root.into(),
            sweep_timer: false,
            ..Options::default()
        });
        handler
            .try_open(&cingulate_store::storage_descriptor(None, root))
            .await
            .unwrap();
        let asker = Stamp {
            principal: Some("reserved:aft".into()),
            scope: Some(
                ScopeStamp::new(
                    Principal::Reserved {
                        module_id: PREFRONTAL_MODULE.into(),
                    },
                    "head",
                    1,
                    ScopeKind::Head,
                )
                .with_owner_authorized(true)
                .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-test".into()))),
            ),
            ..Stamp::default()
        };
        let desktop = Stamp {
            principal: Some("direct".into()),
            operator_surface: true,
            operator_app: Some("alfonso-desktop".into()),
            ..Stamp::default()
        };
        let filed = handler
            .dispatch(
                &asker,
                "consent.request",
                json!({
                    "kind":"tool_permission", "call_key":"folder-verification", "tool":"read",
                    "operation":"read", "paths":["/garden/notes/plan.md"], "pattern":"/garden/**",
                    "scopes":["/garden/notes/**","/garden/**"], "reason":"Read the plan.",
                    "args_hash":"example", "require_presence":true,
                }),
            )
            .await
            .unwrap();
        let answer = json!({"elicitationId":filed["elicitation_id"],"choiceId":"allow_scope_1","clientFeatures":[FOLDER_CHOICE]});
        let refused = handler
            .dispatch(&desktop, "consent.answer", answer.clone())
            .await
            .unwrap();
        assert_eq!(refused["code"], "elicitation_presence_required");
        let checked = handler
            .dispatch_with_context(
                &desktop,
                "consent.answer",
                answer,
                None,
                std::future::ready(true),
            )
            .await
            .unwrap();
        assert_eq!(checked["ok"], true);
        assert_eq!(checked["elicitation"]["presence"], "verified");
        assert_eq!(checked["elicitation"]["answeredChoiceId"], "allow_scope_1");
        let read = handler
            .dispatch(&asker, "consent.get", filed)
            .await
            .unwrap();
        assert_eq!(read["granted_pattern"], "/garden/notes/**");
    }

    #[test]
    fn only_an_answer_from_core_concerns_a_single_notice() {
        let module = |code: &str| CallError::Module(ErrorBody::new(code, "example"));
        for code in ["store_busy", "internal", error_codes::FRAME_TOO_LARGE] {
            assert!(!nobody_answered(&module(code)), "{code}");
        }
        for code in [
            "unknown_module",
            "target_unavailable",
            "module_warming",
            "module_reloading",
            "module_timeout",
        ] {
            assert!(nobody_answered(&module(code)), "{code}");
        }
        assert!(nobody_answered(&CallError::NotSent("refused".into())));
        assert!(nobody_answered(&CallError::OutcomeUnknown("late".into())));
        assert!(nobody_answered(&CallError::RouteDead(Box::new(
            ErrorBody::new("unknown_channel", "example")
        ))));
    }

    #[test]
    fn an_outage_of_core_is_reported_once_and_ends_with_its_first_answer() {
        let delivery = NoticeDelivery::default();
        assert!(!delivery.answered());
        assert!(delivery.failed(1000));
        assert!(delivery.waits(1249) && !delivery.waits(1250));
        assert!(!delivery.failed(1250));
        assert!(delivery.waits(1749) && !delivery.waits(1750));
        for _ in 0..20 {
            assert!(!delivery.failed(2000));
        }
        assert!(delivery.waits(61_999) && !delivery.waits(62_000));
        assert!(delivery.answered());
        assert!(!delivery.waits(0));
        assert!(!delivery.answered());
        assert!(delivery.failed(3000));
    }
}
