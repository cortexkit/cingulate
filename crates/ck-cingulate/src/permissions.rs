//! The permissions inventory belongs to its providers, not the consent store.
//! Catalog and provider failures must never look like an empty grant inventory.
use super::*;
use crate::permissions_deny_check::{self as deny_check, NeedsCheck};
use crate::permissions_email_scope as email_scope;
use crate::permissions_fleet::Fleet;
use crate::permissions_list_warnings::Cause as ListFailure;
use crate::permissions_sign as sign;
use cingulate_store::{FleetRevokeRow, HistoryPermission};
use cortexkit_causes::Causes;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::AtomicU64,
};
use subc_client_rs::consumer::{
    CallError, CallOptions, CatalogList, CloseRouteOptions, SubcConsumer,
};
use subc_protocol::{BindIdentity, RouteTarget};

mod denial_lines;
#[cfg(test)]
mod list_tests;
pub(super) use denial_lines::Cache as DenialRecordCache;
mod module_list;
#[cfg(test)]
mod sign_tests;
use module_list::ModuleList;
mod pending;
pub(super) use pending::PendingRevokes;
mod prepare;
pub(super) mod row_words;

pub(super) const PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const REVOKE: &str = "permissions.revoke";
pub(super) const LAST_READ_CAPABILITY: &str = "permissions-last-read/v1";
const LAST_READ_FEATURE: &str = "last-read-permissions";
pub(super) const INCOMPLETE_CAPABILITY: &str = "permissions-incomplete/v1";
pub(super) const REVOKE_ALL_CAPABILITY: &str = "permissions-revoke-all/v1";
const INCOMPLETE_FEATURE: &str = "incomplete-permissions";
const CATALOG_STATE_FEATURE: &str = "permissions-catalog-state";
const MESSAGE_BUS_MODULE: &str = "ckbus";
/// A denial that counts on several computers can't be removed. Only a record that a
/// person's device signed ends it.
const LIFT_REQUIRED: &str = "lift_required";
static NEXT_ROUTE: AtomicU64 = AtomicU64::new(1);

struct ProviderRoute {
    consumer: Arc<SubcConsumer>,
    target: RouteTarget,
    identity: BindIdentity,
    options: CloseRouteOptions,
    closed: bool,
}

impl ProviderRoute {
    async fn close(mut self) {
        self.consumer
            .close_route(
                self.target.clone(),
                self.identity.clone(),
                self.options.clone(),
            )
            .await;
        self.closed = true;
    }
}

impl Drop for ProviderRoute {
    fn drop(&mut self) {
        if !self.closed {
            // The handler's timeout can cancel a request while its route is
            // opening or awaiting a reply. Cleanup must survive that cancellation.
            let consumer = self.consumer.clone();
            let target = self.target.clone();
            let identity = self.identity.clone();
            let options = self.options.clone();
            tokio::spawn(async move {
                consumer.close_route(target, identity, options).await;
            });
        }
    }
}

#[derive(Debug, Clone)]
pub enum PermissionsCallError {
    Refused(ModuleRefusal),
    Unreachable,
}

/// A module's own refusal of a call, with its reasons if it sent any.
#[derive(Debug, Clone)]
pub struct ModuleRefusal {
    pub code: String,
    pub causes: Option<Causes>,
}

impl<T: Into<String>> From<T> for ModuleRefusal {
    fn from(code: T) -> Self {
        Self {
            code: code.into(),
            causes: None,
        }
    }
}

fn request_error(error: CallError) -> PermissionsCallError {
    match error {
        CallError::Module(error) => PermissionsCallError::Refused(ModuleRefusal {
            causes: error.detail.as_ref().and_then(Causes::from_detail),
            code: error.code,
        }),
        _ => PermissionsCallError::Unreachable,
    }
}

/// The result in a module's ordinary reply. Some modules refuse with such a reply,
/// `{"error": {"code", "message", "detail"?}}`, and not with an Error frame.
fn module_answer(mut reply: Value) -> Result<Value, PermissionsCallError> {
    if let Some(result) = reply.get_mut("result") {
        return Ok(result.take());
    }
    let error = &reply["error"];
    match error["code"].as_str() {
        Some(code) => Err(PermissionsCallError::Refused(ModuleRefusal {
            code: code.to_owned(),
            causes: Causes::from_detail(&error["detail"]),
        })),
        None => Ok(reply),
    }
}

/// The catalog entries and the daemon's completeness marker from one catalog reply.
pub struct PermissionsCatalog {
    pub list: CatalogList,
    pub complete: Option<bool>,
}

/// The daemon catalog and provider calls used by the real permissions handler.
#[async_trait]
pub trait PermissionsRuntime: Send + Sync {
    async fn catalog(&self) -> Result<PermissionsCatalog, String>;
    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError>;
}

pub(super) struct UnavailablePermissionsRuntime;
#[async_trait]
impl PermissionsRuntime for UnavailablePermissionsRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Err("daemon catalog.list unavailable".into())
    }
    async fn call(&self, _: &str, _: &str, _: Value) -> Result<Value, PermissionsCallError> {
        Err(PermissionsCallError::Unreachable)
    }
}

#[async_trait]
impl PermissionsRuntime for DaemonAccessRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let reply = self
            .consumer()
            .await?
            .catalog_snapshot(None)
            .await
            .map_err(|error| error.to_string())?;
        Ok(PermissionsCatalog {
            complete: reply.catalog_complete,
            list: CatalogList {
                generation: reply.generation,
                modules: reply.modules,
                subc_ops: reply.subc_ops,
            },
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        let consumer = self
            .consumer()
            .await
            .map_err(|_| PermissionsCallError::Unreachable)?;
        let options = CallOptions {
            timeout: PROVIDER_TIMEOUT,
            route_retry_deadline: PROVIDER_TIMEOUT,
            ..Default::default()
        };
        // Unique bind identities prevent the SDK's route cache from sharing a
        // route between concurrent calls whose cleanup must be independent.
        let route = ProviderRoute {
            consumer: consumer.clone(),
            target: RouteTarget::ManagementSurface {
                module_id: module.into(),
            },
            identity: BindIdentity::new(
                "cingulate",
                format!("permissions:{}", NEXT_ROUTE.fetch_add(1, Ordering::Relaxed)),
            ),
            options: CloseRouteOptions {
                consumer_identity: options.consumer_identity.clone(),
                reverse_requests: options.reverse_requests.clone(),
                role_versions: options.role_versions.clone(),
                ..Default::default()
            },
            closed: false,
        };
        let result = async {
            let handle = consumer
                .open_route(
                    route.target.clone(),
                    route.identity.clone(),
                    options.clone(),
                )
                .await
                .map_err(|_| PermissionsCallError::Unreachable)?;
            // A handle request never reopens and resends on stale-channel errors,
            // unlike managed `call`: a revoke may already have reached the module.
            // The SDK retries only daemon-origin route_busy refusals on opted-in
            // routes, which prove the request was never forwarded to the module.
            let bytes = consumer
                .request(
                    &handle,
                    serde_json::to_vec(&json!({"method":method,"params":params}))
                        .expect("permissions request serialization"),
                    options,
                )
                .await
                .map_err(request_error)?;
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|_| PermissionsCallError::Unreachable)?;
            module_answer(value)
        }
        .await;
        route.close().await;
        result
    }
}

fn unavailable() -> Refusal {
    Refusal::new(
        "permissions_unavailable",
        "permissions catalog is unavailable",
    )
}

/// A permission call that failed on Approvals' own database.
pub(super) fn store_failed(message: &str, error: &cingulate_store::Error) -> Refusal {
    Refusal::new("permissions_unavailable", message)
        .with_causes(crate::causes::store(error.cause(crate::MODULE_ID)))
}

fn catalog_unavailable() -> Refusal {
    unavailable().with_causes(crate::causes::entry(crate::causes::MODULES_UNKNOWN))
}

fn optional_text<'a>(params: &'a Value, key: &str) -> Result<Option<&'a str>, Refusal> {
    params.get(key).map(|_| text(params, key)).transpose()
}

pub(super) fn inventory_grants_mut(module: &mut Value) -> Option<&mut Vec<Value>> {
    let fields = module.as_object_mut()?;
    if fields.contains_key("last_read") {
        fields
            .get_mut("last_read")?
            .get_mut("grants")?
            .as_array_mut()
    } else {
        fields.get_mut("grants")?.as_array_mut()
    }
}

#[derive(Clone, Copy)]
struct Provider {
    ready: bool,
    supports_list: bool,
    durable: bool,
    fleet: bool,
}

struct ProviderList {
    rows: Vec<Value>,
    incomplete: bool,
}

/// A list that couldn't be read, with the module's own reasons if it sent any.
struct ListUnread {
    status: &'static str,
    causes: Option<Causes>,
}

async fn provider_list(
    runtime: &dyn PermissionsRuntime,
    inner: &Inner,
    module: &str,
    provider: Provider,
    params: Value,
    catalog_order: u64,
) -> Result<ProviderList, ListUnread> {
    let clock = &inner.options.clock;
    let started_ms = clock.now_ms();
    let order = params
        .get("agent_id")
        .is_none()
        .then(|| inner.grant_revokes.inventory_order());
    let mut causes = None;
    let result = if !provider.ready {
        Err(ListFailure::NotReady)
    } else if !provider.supports_list {
        Err(ListFailure::MissingOperation)
    } else {
        match tokio::time::timeout(
            PROVIDER_TIMEOUT,
            runtime.call(module, "permissions.list", params),
        )
        .await
        {
            Ok(Ok(mut reply)) => match reply
                .get_mut("grants")
                .and_then(Value::as_array_mut)
                .map(std::mem::take)
            {
                Some(rows) => {
                    let incomplete = inner.permissions_list_warnings.incomplete(module, &reply);
                    Ok(ProviderList { rows, incomplete })
                }
                None => Err(ListFailure::MissingGrants),
            },
            Ok(Err(PermissionsCallError::Refused(refusal))) => {
                causes = refusal.causes;
                Err(ListFailure::refused(refusal.code))
            }
            Ok(Err(PermissionsCallError::Unreachable)) => Err(ListFailure::Unreachable),
            Err(_) => Err(ListFailure::Timeout),
        }
    };
    let now_ms = clock.now_ms();
    match result {
        Ok(ProviderList {
            mut rows,
            incomplete,
        }) => {
            inner
                .permissions_list_warnings
                .observe(module, None, started_ms, now_ms);
            rows.retain_mut(|row| {
                let shown = inner.module_warnings.sanitize(module, row);
                inner.email_scope_warnings.sanitize(module, row);
                inner.module_warnings.bind(module, row);
                shown
            });
            if let Some(order) = order {
                inner.grant_revokes.remember(
                    module,
                    catalog_order,
                    order,
                    (started_ms, now_ms),
                    &rows,
                    incomplete,
                );
            }
            Ok(ProviderList { rows, incomplete })
        }
        Err(cause) => {
            let status = cause.status();
            inner
                .permissions_list_warnings
                .observe(module, Some(cause), started_ms, now_ms);
            Err(ListUnread { status, causes })
        }
    }
}

async fn revoke_here<'a>(
    runtime: &dyn PermissionsRuntime,
    inner: &Inner,
    provider: Provider,
    module: &str,
    id: &str,
    no_bus: bool,
    prepared: &'a PreparedRevoke,
) -> (Value, Vec<&'a Value>) {
    if prepared.remembered {
        // A shared row id may now name a newer grant the person never saw.
        // Keep the queued removal, which retains the reviewed fleet identity
        // and gives the holder a request time. A direct {id} has neither.
        return (json!({"outcome":"pending"}), Vec::new());
    }
    let durable_delivery = provider.durable && !no_bus;
    let unreachable = if durable_delivery {
        "pending"
    } else {
        "module_unreachable"
    };
    if !provider.ready {
        return (json!({"outcome":unreachable}), Vec::new());
    }
    // A lost reply does not prove the grant survived. A durable revoke's
    // confirmation resolves the uncertainty.
    let mut ended = Vec::new();
    let answer = match tokio::time::timeout(
        PROVIDER_TIMEOUT,
        runtime.call(module, REVOKE, json!({"id":id})),
    )
    .await
    {
        Ok(Ok(reply)) => match reply["outcome"].as_str() {
            Some("not_found") => {
                inner
                    .grant_revokes
                    .forget_removed_row(module, id, None, None);
                json!({"outcome":"already_gone"})
            }
            Some("revoked") => {
                let causes = Causes::from_object(&reply);
                inner
                    .grant_revokes
                    .forget_removed_row(module, id, None, None);
                let outcome = if reply["stopping"] == true {
                    "stopping"
                } else {
                    "revoked"
                };
                // A completed removal's message is optional, unlike save_unconfirmed's.
                let mut answer = if reply.get("message").is_none() {
                    json!({"outcome":outcome})
                } else {
                    match pending_message(&reply) {
                        Ok(message) => json!({"outcome":outcome,"message":message}),
                        Err(cause) => {
                            tracing::warn!(
                                module,
                                cause,
                                "ignored invalid permissions revoke message"
                            );
                            json!({"outcome":outcome})
                        }
                    }
                };
                ended = inner.linked_row_warnings.ended(
                    module,
                    id,
                    reply.get("ended"),
                    prepared.live_rows.as_deref().map(Vec::as_slice),
                );
                if !ended.is_empty() {
                    answer["ended"] =
                        Value::Array(ended.iter().map(|row| row["id"].clone()).collect());
                }
                with_causes(answer, module, causes)
            }
            Some("save_unconfirmed") if provider.durable => {
                let answer = match pending_message(&reply) {
                    Ok(message) => json!({"outcome":"pending","message":message}),
                    Err(cause) => {
                        tracing::warn!(module, cause, "ignored invalid permissions revoke message");
                        json!({"outcome":unreachable})
                    }
                };
                with_causes(answer, module, Causes::from_object(&reply))
            }
            _ => json!({"outcome":unreachable}),
        },
        Ok(Err(PermissionsCallError::Refused(refusal))) if durable_delivery => {
            // The stored removal still reaches the holder over the message bus,
            // so "refused" would tell the person that the permission stays.
            tracing::warn!(
                module,
                refusal_code = %diagnostic_token(&refusal.code),
                "module refused the direct removal; its stored removal stays pending"
            );
            with_causes(json!({"outcome":"pending"}), module, refusal.causes)
        }
        Ok(Err(PermissionsCallError::Refused(refusal))) => {
            with_causes(refused(&refusal.code), module, refusal.causes)
        }
        _ => json!({"outcome":unreachable}),
    };
    (answer, ended)
}

/// `answer` with the reasons that the module itself gave, so that an app can word them.
/// The module's name is filled in where it's missing. An entry that breaks the rules of
/// the shared list is left out.
fn with_causes(answer: Value, module: &str, causes: Option<Causes>) -> Value {
    let named = causes.into_iter().flat_map(Causes::into_vec).map(|cause| {
        if cause.module.is_some() {
            cause
        } else {
            cause.with_module(module)
        }
    });
    match Causes::new(named.filter(|cause| cause.check().is_ok()).collect()) {
        Ok(causes) => causes.add_to_object(Some(answer)),
        Err(_) => answer,
    }
}

fn pending_message(reply: &Value) -> Result<&str, &'static str> {
    let message = reply
        .get("message")
        .ok_or("message_missing")?
        .as_str()
        .ok_or("message_not_string")?;
    if !(1..=200).contains(&message.chars().count()) {
        return Err("message_length");
    }
    if message.trim() != message {
        return Err("message_outer_whitespace");
    }
    if message
        .chars()
        .any(cingulate_decode::hidden_characters::is_strict_name_hidden)
    {
        return Err("message_forbidden_character");
    }
    Ok(message)
}

/// The person's own surfaces may use the page. A simulator may only read it.
fn admit(stamp: &Stamp, reads_page: bool) -> Result<(), Refusal> {
    let admitted = (stamp.label() == "direct" && crate::federated::facts(stamp)?.is_none())
        || (stamp.label() == "reserved:callosum"
            && (stamp.operator_surface || (reads_page && stamp.sim_surface)));
    if admitted {
        return Ok(());
    }
    Err(Refusal::new(
        "permissions_operator_required",
        "permissions operations need the operator: reserved:callosum on an operator surface, or direct",
    ))
}

/// Every module that holds permissions, and the display names of all modules.
fn read_providers(catalog: CatalogList) -> (BTreeMap<String, Provider>, BTreeMap<String, String>) {
    let mut providers = BTreeMap::new();
    let mut display_names = BTreeMap::new();
    for entry in catalog.modules {
        if let Some(display_name) = entry.display_name {
            display_names.insert(entry.module_id.clone(), display_name);
        }
        if let Some(capabilities) = entry.capabilities.filter(|capabilities| {
            capabilities
                .provides
                .iter()
                .any(|cap| cap == "permissions/v1")
        }) {
            let supports_list = entry.roles.iter().any(|role| {
                matches!(role, ProviderRole::ManagementSurface { operations, .. }
                    if operations.iter().any(|op| op.name == "permissions.list"))
            });
            let durable = capabilities
                .provides
                .iter()
                .any(|cap| cap == grant_revoke::CAPABILITY);
            let fleet = capabilities
                .provides
                .iter()
                .any(|cap| cap == permissions_fleet::CAPABILITY);
            providers.insert(
                entry.module_id,
                Provider {
                    ready: entry.ready,
                    supports_list,
                    durable,
                    fleet,
                },
            );
        }
    }
    (providers, display_names)
}

/// Give a holder without a label the name that its module has in the catalog. Only
/// CortexKit's own `module` holders take one; an `installed_module` label stays the
/// module's own claim, and surfaces show `module_id` beside it.
fn name_holder(grant: &mut Value, display_names: &BTreeMap<String, String>) {
    let Some(holder) = grant.get_mut("holder").and_then(Value::as_object_mut) else {
        return;
    };
    if holder.get("kind").and_then(Value::as_str) != Some("module") || holder.contains_key("label")
    {
        return;
    }
    if let Some(display_name) = holder
        .get("module_id")
        .and_then(Value::as_str)
        .and_then(|id| display_names.get(id))
    {
        holder.insert("label".into(), json!(display_name));
    }
}

fn refused(code: &str) -> Value {
    json!({"outcome":"refused","code":code})
}

struct ScopedRevoke<'a> {
    all: bool,
    targets: Vec<Target<'a>>,
}

struct Target<'a> {
    module: &'a str,
    id: &'a str,
    grant_id: Option<&'a str>,
    row_key: Option<&'a str>,
}

impl Target<'_> {
    fn result(&self, mut outcome: Value, row_key: Option<&str>) -> Value {
        outcome["module"] = json!(self.module);
        outcome["id"] = json!(self.id);
        if let Some(key) = row_key.or(self.row_key) {
            outcome["row_key"] = json!(key);
        }
        outcome
    }
}

impl<'a> ScopedRevoke<'a> {
    fn parse(params: &'a Value) -> Result<Self, Refusal> {
        let all = match text(params, "scope")? {
            "this_computer" => false,
            "all_computers" => true,
            _ => return Err(invalid("permissions revoke scope is not supported")),
        };
        let targets = params["targets"]
            .as_array()
            .filter(|targets| !targets.is_empty())
            .ok_or_else(|| invalid("permissions revoke requires a nonempty targets array"))?;
        let mut parsed = Vec::new();
        for target in targets {
            parsed.push(Target {
                module: text(target, "module")?,
                id: text(target, "id")?,
                grant_id: optional_text(target, "grant_id")?,
                row_key: optional_text(target, "row_key")?,
            });
        }
        Ok(Self {
            all,
            targets: parsed,
        })
    }

    fn refuse(&self, outcome: Value) -> Value {
        json!({"results":self.targets.iter().map(|target| target.result(outcome.clone(), None)).collect::<Vec<_>>()})
    }
}

#[cfg_attr(test, derive(Default))]
struct PreparedRevoke {
    snapshot: Option<FleetRevokeRow>,
    /// The revoke an all-computers removal of this row already queued, kept
    /// with the row until the removal completes.
    queued: Option<String>,
    /// The module lists the row itself right now.
    listed: bool,
    check: Option<NeedsCheck>,
    remembered: bool,
    /// The permission as it was read, for the history.
    row: Option<Value>,
    /// The live pre-read that contained the pressed row, shared across targets.
    live_rows: Option<Arc<Vec<Value>>>,
}

/// Everything needed after the person confirmed and the targets were checked.
/// None of it borrows the caller's route, which can close during the removal.
struct ConfirmedRemoval {
    module: String,
    id: String,
    provider: Provider,
    checked: bool,
    prepared: PreparedRevoke,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemovalScope {
    Single,
    ThisComputer,
    AllComputers,
}

/// Outcomes in request order, with the reviewed row key for shared permissions.
type RemovalReplies = Result<Vec<(Value, Option<String>)>, Refusal>;

/// A target missing from an unreadable holder gets the device check first. If
/// it still cannot be read after the check, the request cannot validate it.
#[allow(clippy::too_many_arguments)]
async fn preflight(
    runtime: &Arc<dyn PermissionsRuntime>,
    inner: &Arc<Inner>,
    providers: &BTreeMap<String, Provider>,
    names: &BTreeMap<String, String>,
    scoped: &ScopedRevoke<'_>,
    kept: &[FleetRevokeRow],
    before_check: bool,
    no_bus: bool,
    catalog_order: u64,
) -> Result<Vec<PreparedRevoke>, Value> {
    // Read each holder once, up to four at a time. The order in which they
    // answer must not decide which target's problem the person sees first.
    let mut modules = scoped
        .targets
        .iter()
        .map(|target| target.module)
        .collect::<BTreeSet<_>>()
        .into_iter();
    let mut calls = tokio::task::JoinSet::new();
    let mut inventories = BTreeMap::new();
    loop {
        while calls.len() < 4 {
            let Some(module) = modules.next() else { break };
            let Some(&provider) = providers.get(module) else {
                continue;
            };
            if scoped.all && !(provider.fleet && provider.durable && !no_bus) {
                continue;
            }
            let (module, runtime, inner) = (module.to_owned(), runtime.clone(), inner.clone());
            calls.spawn(async move {
                let rows = match provider_list(
                    runtime.as_ref(),
                    &inner,
                    &module,
                    provider,
                    json!({}),
                    catalog_order,
                )
                .await
                {
                    Ok(list) => (Some(Arc::new(list.rows)), false),
                    Err(_) if provider.durable && !no_bus => (
                        inner
                            .grant_revokes
                            .last_read(&module)
                            .map(|read| Arc::new(read.rows)),
                        true,
                    ),
                    Err(_) => (None, false),
                };
                (module, rows)
            });
        }
        let Some(result) = calls.join_next().await else {
            break;
        };
        if let Ok((module, rows)) = result {
            inventories.insert(module, rows);
        }
    }
    let mut prepared = Vec::new();
    for target in &scoped.targets {
        let Some(&provider) = providers.get(target.module) else {
            return Err(refused("not_a_provider"));
        };
        if scoped.all && !(provider.fleet && provider.durable && !no_bus) {
            // A refusal needs no fresh read: the page that the person looks at was
            // read before, and tells whether only a lift can end this row.
            let read = inner.grant_revokes.last_read(target.module);
            let shared_deny = read.is_some_and(|read| {
                (read.rows.iter()).any(|row| row["id"] == target.id && sign::is_shared_deny(row))
            });
            return Err(refused(if shared_deny {
                LIFT_REQUIRED
            } else {
                "scope_unsupported"
            }));
        }
        // No removal can reach this module now, so nobody is asked to verify
        // who they are for it.
        if !provider.ready && !(provider.durable && !no_bus) {
            return Err(json!({"outcome":"module_unreachable"}));
        }
        let Some((rows, remembered)) = inventories.get(target.module) else {
            return Err(json!({"outcome":"module_unreachable"}));
        };
        let name = names
            .get(target.module)
            .map_or(target.module, String::as_str);
        let matching = rows
            .as_ref()
            .and_then(|rows| rows.iter().find(|row| row["id"] == target.id));
        // Told first in every scope: the app then offers what can end the denial.
        if matching.is_some_and(sign::is_shared_deny) {
            return Err(refused(LIFT_REQUIRED));
        }
        if rows.is_none() || (*remembered && matching.is_none()) {
            if !before_check {
                return Err(json!({"outcome":"module_unreachable"}));
            }
            prepared.push(PreparedRevoke {
                snapshot: None,
                queued: None,
                listed: false,
                check: deny_check::classify(deny_check::TargetRow::Unreadable, name),
                remembered: false,
                row: None,
                live_rows: None,
            });
            continue;
        }
        let kept_row = kept.iter().find(|row| {
            row.module == target.module
                && row.row_id == target.id
                && target.grant_id.is_none_or(|id| id == row.grant_id)
                && target.row_key.is_none_or(|key| key == row.row_key)
        });
        let row = matching.or_else(|| scoped.all.then_some(kept_row).flatten().map(|row| &row.row));
        let check = deny_check::classify(deny_check::TargetRow::Listed(row), name);
        let read = row.cloned();
        let live_rows = if matching.is_some() && !*remembered && !scoped.all {
            rows.clone()
        } else {
            None
        };
        if let Some((fleet, row)) = row.and_then(|row| Some((Fleet::from_row(row)?, row))) {
            let Some(grant_id) = target.grant_id else {
                return Err(refused("grant_id_required"));
            };
            if fleet.grant_id != grant_id || target.row_key.is_some_and(|key| key != fleet.row_key)
            {
                return Err(refused("row_changed"));
            }
            let queued = kept_row
                .filter(|row| {
                    scoped.all && row.grant_id == fleet.grant_id && row.row_key == fleet.row_key
                })
                .and_then(|row| row.revoke_id.clone());
            prepared.push(PreparedRevoke {
                snapshot: Some(fleet.snapshot(target.module, target.id, row.clone())),
                queued,
                listed: matching.is_some() && !*remembered,
                check,
                remembered: *remembered,
                row: read,
                live_rows,
            });
        } else {
            if target.grant_id.is_some() {
                return Err(refused("row_changed"));
            }
            if scoped.all {
                return Err(refused("scope_unsupported"));
            }
            prepared.push(PreparedRevoke {
                snapshot: None,
                queued: None,
                listed: false,
                check,
                remembered: *remembered,
                row: read,
                live_rows,
            });
        }
    }
    Ok(prepared)
}

impl Handler {
    async fn scoped_kept_rows(&self) -> Result<Vec<FleetRevokeRow>, Refusal> {
        self.inner
            .store
            .lock()
            .await
            .as_ref()
            .map(ConsentStore::fleet_revoke_rows)
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|error| {
                tracing::warn!(%error, "could not read kept fleet permissions");
                unavailable().with_causes(crate::causes::store(error.cause(crate::MODULE_ID)))
            })
    }

    #[allow(clippy::too_many_arguments)]
    async fn revoke_scoped(
        &self,
        stamp: &Stamp,
        runtime: &Arc<dyn PermissionsRuntime>,
        providers: &BTreeMap<String, Provider>,
        names: &BTreeMap<String, String>,
        scoped: ScopedRevoke<'_>,
        ctx: Option<&RequestCtx>,
        no_bus: bool,
        catalog_order: u64,
    ) -> Reply {
        let kept = self.scoped_kept_rows().await?;
        let reviewed = match preflight(
            runtime,
            &self.inner,
            providers,
            names,
            &scoped,
            &kept,
            true,
            no_bus,
            catalog_order,
        )
        .await
        {
            Ok(reviewed) => reviewed,
            Err(outcome) => return Ok(scoped.refuse(outcome)),
        };
        let count = scoped.targets.len();
        let scope = if scoped.all {
            "all computers"
        } else {
            "this computer"
        };
        let noun = if count == 1 {
            "permission"
        } else {
            "permissions"
        };
        // One check covers the batch. When any target may be a denial, it is
        // the device check, naming each such row.
        let checked: Vec<_> = reviewed
            .iter()
            .filter_map(|prepared| prepared.check.clone())
            .collect();
        let confirmed = if checked.is_empty() {
            confirm_operation_on_route(ctx, &format!("Revoke {count} {noun} on {scope}"), REVOKE)
                .await
        } else {
            confirm_operation_on_route(
                ctx,
                &deny_check::batch_summary(count, scope, &checked),
                deny_check::OPERATION,
            )
            .await
        };
        if !confirmed {
            return Ok(scoped.refuse(refused("operator_confirmation_declined")));
        }
        if scoped.all {
            let catalog = tokio::time::timeout(PROVIDER_TIMEOUT, runtime.catalog())
                .await
                .map_err(|_| catalog_unavailable())?
                .map_err(|_| catalog_unavailable())?;
            if scoped.targets.iter().any(|target| {
                !catalog.list.modules.iter().any(|entry| {
                    entry.module_id == target.module
                        && entry.capabilities.as_ref().is_some_and(|caps| {
                            caps.provides
                                .iter()
                                .any(|cap| cap == permissions_fleet::CAPABILITY)
                                && caps
                                    .provides
                                    .iter()
                                    .any(|cap| cap == grant_revoke::CAPABILITY)
                        })
                })
            }) {
                return Ok(scoped.refuse(refused("scope_unsupported")));
            }
        }
        // The confirmation may have waited for a person while a provider
        // replaced one of the reviewed grants. Check every target again first.
        let kept = self.scoped_kept_rows().await?;
        let prepared = match preflight(
            runtime,
            &self.inner,
            providers,
            names,
            &scoped,
            &kept,
            false,
            no_bus,
            catalog_order,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(outcome) => return Ok(scoped.refuse(outcome)),
        };
        let scope = if scoped.all {
            RemovalScope::AllComputers
        } else {
            RemovalScope::ThisComputer
        };
        let removals = scoped
            .targets
            .iter()
            .zip(prepared)
            .zip(reviewed)
            .map(|((target, prepared), reviewed)| ConfirmedRemoval {
                module: target.module.to_owned(),
                id: target.id.to_owned(),
                provider: providers[target.module],
                // A row's effect is fixed under its id, so the read before the
                // check decides which events include the device check.
                checked: reviewed.check.is_some(),
                prepared,
            })
            .collect();
        let outcomes = self
            .finish_removals(stamp, runtime, removals, scope, no_bus, names)
            .await?;
        let results: Vec<_> = scoped
            .targets
            .iter()
            .zip(outcomes)
            .map(|(target, (outcome, key))| target.result(outcome, key.as_deref()))
            .collect();
        Ok(json!({"results":results}))
    }

    /// Dropping the request on cancellation drops only the join handle. Once
    /// accepted, a removal and its history must outlive the requesting page.
    async fn finish_removals(
        &self,
        stamp: &Stamp,
        runtime: &Arc<dyn PermissionsRuntime>,
        removals: Vec<ConfirmedRemoval>,
        scope: RemovalScope,
        no_bus: bool,
        display_names: &BTreeMap<String, String>,
    ) -> RemovalReplies {
        let row_key = |removal: &ConfirmedRemoval| {
            let row = removal.prepared.snapshot.as_ref()?;
            Some(row.row_key.clone())
        };
        let keys: Vec<_> = removals.iter().map(row_key).collect();
        let removing = tokio::spawn(self.clone().apply_removals(
            stamp.clone(),
            runtime.clone(),
            removals,
            scope,
            no_bus,
            display_names.clone(),
        ));
        removing.await.unwrap_or_else(|error| {
            // An error for the whole call would say that nothing was removed.
            tracing::error!(%error, "a removal stopped before it was finished");
            let unknown = json!({"outcome":"module_unreachable"});
            Ok(keys.into_iter().map(|key| (unknown.clone(), key)).collect())
        })
    }

    async fn apply_removals(
        self,
        stamp: Stamp,
        runtime: Arc<dyn PermissionsRuntime>,
        removals: Vec<ConfirmedRemoval>,
        scope: RemovalScope,
        no_bus: bool,
        display_names: BTreeMap<String, String>,
    ) -> RemovalReplies {
        let all = scope == RemovalScope::AllComputers;
        let mut results = Vec::with_capacity(removals.len());
        let mut device_to_remember = stamp.answering_device();
        for ConfirmedRemoval {
            module,
            id,
            provider,
            checked,
            prepared,
        } in removals
        {
            let turn = self.inner.grant_revokes.turn(&module, &id).await;
            let row = prepared.snapshot.as_ref();
            let repeated = prepared.queued.is_some()
                || self
                    .removal_asked_before(&module, &id, prepared.row.as_ref(), all)
                    .await;
            let saved: Result<_, Refusal> = async {
                if let (Some(queued), Some(row)) = (&prepared.queued, row) {
                    self.repeat_fleet_revoke(row, queued, checked, prepared.listed)
                        .await?;
                } else if provider.durable && !no_bus {
                    let row = row.map(|row| (row, all));
                    let stored = self.store_grant_revoke(&module, &id, row, checked);
                    return stored.await.map(Some);
                } else if let Some(row) = row {
                    let saved = self
                        .with_store(|store| {
                            store.save_local_fleet_revoke(row, self.inner.options.clock.now_ms())
                        })
                        .await;
                    if scope == RemovalScope::Single {
                        // Legacy callers still get the direct call even if no consent store is open.
                        if let Err(error) = saved {
                            tracing::warn!(%error, module, "could not keep legacy fleet revoke row");
                        }
                    } else {
                        saved?;
                    }
                }
                Ok(None)
            }
            .await;
            let stored = match saved {
                Ok(stored) => stored,
                // Nothing was removed yet, so the whole call can fail and be repeated.
                Err(refusal) if results.is_empty() => return Err(refusal),
                // The ones before are removed. Only this one is refused.
                Err(refusal) => {
                    let outcome = with_causes(
                        refused(refusal.code),
                        MODULE_ID,
                        refusal.causes.map(|causes| *causes),
                    );
                    results.push((outcome, prepared.snapshot.map(|row| row.row_key)));
                    continue;
                }
            };
            let (outcome, ended) = if all {
                (json!({"outcome":"pending"}), Vec::new())
            } else {
                revoke_here(
                    runtime.as_ref(),
                    &self.inner,
                    provider,
                    &module,
                    &id,
                    no_bus,
                    &prepared,
                )
                .await
            };
            if !repeated {
                self.record_removal(
                    &stamp,
                    &outcome,
                    prepared.row.as_ref(),
                    &ended,
                    prepared.check.as_ref(),
                    (&module, &display_names),
                    all,
                    checked,
                    &mut device_to_remember,
                )
                .await;
            }
            drop(turn);
            if let Some(stored) = stored {
                stored.send().await;
            }
            results.push((outcome, prepared.snapshot.map(|row| row.row_key)));
        }
        Ok(results)
    }

    async fn removal_asked_before(
        &self,
        module: &str,
        id: &str,
        row: Option<&Value>,
        all_computers: bool,
    ) -> bool {
        let guard = self.inner.store.lock().await;
        let pending = guard
            .as_ref()
            .and_then(|store| store.pending_permission_revokes_for(module, id).ok());
        pending.is_some_and(|revokes| pending::asked_before(&revokes, row, all_computers))
    }

    /// Write a removal into the history, unless nothing was removed.
    #[allow(clippy::too_many_arguments)]
    async fn record_removal(
        &self,
        stamp: &Stamp,
        outcome: &Value,
        row: Option<&Value>,
        ended: &[&Value],
        check: Option<&NeedsCheck>,
        (module_id, display_names): (&str, &BTreeMap<String, String>),
        all_computers: bool,
        verified: bool,
        device_to_remember: &mut Option<&str>,
    ) {
        if !matches!(
            outcome["outcome"].as_str(),
            Some("revoked" | "stopping" | "pending")
        ) {
            return;
        }
        let exception = check.and_then(deny_check::unidentified);
        let named = |row: &Value| {
            let mut row = row.clone();
            name_holder(&mut row, display_names);
            row
        };
        let row = row.map(named);
        let ended: Vec<_> = ended.iter().copied().map(named).collect();
        let ended: Vec<_> = ended.iter().collect();
        let removed = HistoryPermission {
            exception: exception.as_deref(),
            row: row.as_ref(),
            module: display_names
                .get(module_id)
                .map_or(module_id, String::as_str),
            module_id,
            all_computers,
        };
        let generation = self.inner.history_generation.load(Ordering::Relaxed);
        self.record_removed_permission(stamp, removed, &ended, verified)
            .await;
        // All the entries of this removal name the same device.
        if let Some(device) = device_to_remember.take() {
            self.keep_names_of_answer(Some(device), generation);
        }
    }
}

impl Handler {
    pub fn set_permissions_runtime(&self, runtime: Arc<dyn PermissionsRuntime>) {
        *self
            .inner
            .permissions_runtime
            .lock()
            .expect("permissions runtime lock") = runtime;
    }

    pub(super) fn permissions_runtime(&self) -> Arc<dyn PermissionsRuntime> {
        self.inner
            .permissions_runtime
            .lock()
            .expect("permissions runtime lock")
            .clone()
    }

    pub(super) async fn permissions_dispatch(
        &self,
        stamp: &Stamp,
        method: &str,
        params: &Value,
        ctx: Option<&RequestCtx>,
    ) -> Option<Reply> {
        match method {
            "permissions.list_all" | REVOKE => {
                Some(self.permissions(stamp, method, params, ctx).await)
            }
            crate::went_back::SEEN => Some(self.went_back_seen(stamp, params).await),
            sign::PREPARE => Some(self.prepare_signature(stamp, params).await),
            _ => None,
        }
    }

    async fn permissions(
        &self,
        stamp: &Stamp,
        method: &str,
        params: &Value,
        ctx: Option<&RequestCtx>,
    ) -> Reply {
        admit(stamp, method == "permissions.list_all")?;
        if !params.is_object() {
            return Err(invalid("permissions params must be an object").reason("param_type"));
        }
        let agent_id = if method == "permissions.list_all" {
            optional_text(params, "agent_id")?
        } else {
            None
        };
        let since_version = if method == "permissions.list_all" {
            optional_text(params, "since_version")?
        } else {
            None
        };
        let show_email_scope = method == "permissions.list_all"
            && checked_feature_declared(params, email_scope::FEATURE)?;
        let show_email_replies = method == "permissions.list_all"
            && checked_feature_declared(params, email_scope::REPLIES_FEATURE)?;
        let show_last_read = method == "permissions.list_all"
            && checked_feature_declared(params, LAST_READ_FEATURE)?;
        let show_incomplete = method == "permissions.list_all"
            && checked_feature_declared(params, INCOMPLETE_FEATURE)?;
        let show_catalog_state = method == "permissions.list_all"
            && checked_feature_declared(params, CATALOG_STATE_FEATURE)?;
        let show_went_back = method == "permissions.list_all"
            && checked_feature_declared(params, crate::went_back::FEATURE)?;
        let signs =
            method == "permissions.list_all" && checked_feature_declared(params, sign::FEATURE)?;
        let scoped = if method == REVOKE && params.get("targets").is_some() {
            Some(ScopedRevoke::parse(params)?)
        } else {
            None
        };
        let target = if method == REVOKE && scoped.is_none() {
            Some((text(params, "module")?, text(params, "id")?))
        } else {
            None
        };
        let runtime = self.permissions_runtime();
        let inventory = &self.inner.grant_revokes;
        let module_list = if method == "permissions.list_all" {
            ModuleList::read_for_page(runtime.as_ref(), inventory).await?
        } else {
            ModuleList::read(runtime.as_ref(), inventory).await?
        };
        let modules_missing = module_list.incomplete();
        let ModuleList {
            order: catalog_order,
            catalog,
        } = module_list;
        // Only a complete catalog proves the bus is absent. An incomplete list
        // refuses durable removals below; an older reply without the marker
        // retains the established durable path.
        let bus_listed = catalog
            .list
            .modules
            .iter()
            .any(|entry| entry.module_id == MESSAGE_BUS_MODULE);
        let no_bus = !bus_listed && catalog.complete == Some(true);
        let bus_list_incomplete = !bus_listed && catalog.complete == Some(false);
        if catalog.complete == Some(true) {
            self.inner.grant_revokes.observe_catalog(
                catalog_order,
                catalog
                    .list
                    .modules
                    .iter()
                    .map(|entry| entry.module_id.clone())
                    .collect(),
            );
        }
        let complete_catalog = catalog.complete == Some(true);
        let catalog = catalog.list;
        let devices_ready = !(catalog.modules.iter())
            .any(|entry| entry.module_id == permissions_fleet::CONNECTED_DEVICES && !entry.ready);
        let (providers, display_names) = read_providers(catalog);
        if let Some(scoped) = scoped {
            if bus_list_incomplete
                && scoped.targets.iter().any(|target| {
                    providers
                        .get(target.module)
                        .is_some_and(|provider| provider.durable)
                })
            {
                return Err(catalog_unavailable());
            }
            return self
                .revoke_scoped(
                    stamp,
                    &runtime,
                    &providers,
                    &display_names,
                    scoped,
                    ctx,
                    no_bus,
                    catalog_order,
                )
                .await;
        }
        if let Some((module, id)) = target {
            let Some(&provider) = providers.get(module) else {
                return Ok(json!({"outcome":"refused","code":"not_a_provider"}));
            };
            if bus_list_incomplete && provider.durable {
                return Err(catalog_unavailable());
            }
            if !provider.ready && !(provider.durable && !no_bus) {
                return Ok(json!({"outcome":"module_unreachable"}));
            }
            // Read the row first: removing a denial, a row with an unknown
            // effect, or a row that can't be read needs the device check.
            let rows = provider_list(
                runtime.as_ref(),
                &self.inner,
                module,
                provider,
                json!({}),
                catalog_order,
            )
            .await;
            let remembered = (rows.is_err() && provider.durable && !no_bus)
                .then(|| self.inner.grant_revokes.last_read(module))
                .flatten();
            let remembered_row = remembered
                .as_ref()
                .and_then(|read| read.rows.iter().find(|row| row["id"] == id));
            let current_row = rows
                .as_ref()
                .ok()
                .and_then(|list| list.rows.iter().find(|row| row["id"] == id));
            if current_row
                .or(remembered_row)
                .is_some_and(sign::is_shared_deny)
            {
                return Ok(refused(LIFT_REQUIRED));
            }
            let target_row = if rows.is_ok() || remembered_row.is_some() {
                deny_check::TargetRow::Listed(current_row.or(remembered_row))
            } else {
                deny_check::TargetRow::Unreadable
            };
            let check = deny_check::classify(
                target_row,
                display_names.get(module).map_or(module, String::as_str),
            );
            let confirmed = match &check {
                None => {
                    let summary = match display_names.get(module) {
                        Some(name) => format!("Revoke this permission in {name}"),
                        None => "Revoke this permission".into(),
                    };
                    confirm_operation_on_route(ctx, &summary, REVOKE).await
                }
                Some(check) => {
                    confirm_operation_on_route(
                        ctx,
                        &deny_check::single_summary(check),
                        deny_check::OPERATION,
                    )
                    .await
                }
            };
            if !confirmed {
                return Ok(json!({"outcome":"refused","code":"operator_confirmation_declined"}));
            }
            let read_row = current_row.or(remembered_row);
            // Keep a copy of the permission that this removal ends: other
            // computers may still have it.
            let fleet = read_row
                .and_then(|row| Some(Fleet::from_row(row)?.snapshot(module, id, row.clone())));
            let contained_pressed = current_row.is_some();
            let read_row = read_row.cloned();
            let live_rows = rows
                .ok()
                .filter(|_| contained_pressed)
                .map(|list| Arc::new(list.rows));
            let removal = ConfirmedRemoval {
                module: module.to_owned(),
                id: id.to_owned(),
                provider,
                checked: check.is_some(),
                prepared: PreparedRevoke {
                    snapshot: fleet,
                    queued: None,
                    listed: false,
                    check,
                    remembered: remembered_row.is_some(),
                    row: read_row,
                    live_rows,
                },
            };
            let (outcome, _) = self
                .finish_removals(
                    stamp,
                    &runtime,
                    vec![removal],
                    RemovalScope::Single,
                    no_bus,
                    &display_names,
                )
                .await?
                .pop()
                .expect("one removal");
            return Ok(outcome);
        }

        let list_params = agent_id.map_or_else(|| json!({}), |id| json!({"agent_id":id}));
        let mut calls = tokio::task::JoinSet::new();
        let deadline = tokio::time::Instant::now() + PROVIDER_TIMEOUT;
        let mut denial_reads = signs.then(|| {
            let cache = &self.inner.denial_records;
            if complete_catalog {
                cache.observe_catalog(catalog_order, &providers);
            }
            denial_lines::ListReads::new(cache, deadline)
        });
        for (module, &provider) in &providers {
            let runtime = runtime.clone();
            let inner = self.inner.clone();
            let params = list_params.clone();
            let name = module.clone();
            calls.spawn(async move {
                match provider_list(
                    runtime.as_ref(),
                    &inner,
                    &name,
                    provider,
                    params,
                    catalog_order,
                )
                .await
                {
                    Ok(list) => {
                        let mut entry = json!({"module":name,"status":"ok","grants":list.rows});
                        if show_incomplete && list.incomplete {
                            entry["incomplete"] = json!(true);
                        }
                        (entry, list.incomplete)
                    }
                    Err(unread) => {
                        let entry = json!({"module":name,"status":unread.status});
                        (with_causes(entry, &name, unread.causes), false)
                    }
                }
            });
        }
        let mut entries = BTreeMap::new();
        let mut partial = BTreeSet::new();
        while let Some(call) = calls.join_next().await {
            let Ok((entry, incomplete)) = call else {
                continue;
            };
            let module = entry["module"].as_str().expect("inventory module id");
            if let (Some(reads), Some(rows)) = (&mut denial_reads, entry["grants"].as_array()) {
                reads.observe(
                    &runtime,
                    module,
                    catalog_order,
                    rows,
                    agent_id.is_none() && !incomplete,
                );
            }
            if incomplete {
                partial.insert(module.to_owned());
            }
            entries.insert(module.to_owned(), entry);
        }
        let mut modules: Vec<_> = providers
            .keys()
            .map(|module| {
                entries
                    .remove(module)
                    .unwrap_or_else(|| json!({"module":module,"status":"unreachable"}))
            })
            .collect();
        let (pending, kept, has_store) = self.inner.store.lock().await.as_ref()
            .map(|store| Ok::<_, cingulate_store::Error>((store.pending_permission_revokes()?, store.fleet_revoke_rows()?, true)))
            .transpose()
            .map_err(|error| {
                tracing::warn!(%error, "could not read pending grant revokes for permissions inventory");
                store_failed("pending grant revokes could not be read", &error)
            })?
            .unwrap_or_default();
        let pending = PendingRevokes::new(pending);
        for module in &mut modules {
            let module_id = module["module"]
                .as_str()
                .expect("inventory module id")
                .to_owned();
            if show_last_read
                && has_store
                && !no_bus
                && !bus_list_incomplete
                && module["status"] == "unreachable"
                && providers[&module_id].durable
            {
                if let Some(mut read) = self.inner.grant_revokes.last_read(&module_id) {
                    let now = self.inner.options.clock.now_ms();
                    read.rows.retain(|row| {
                        agent_id.is_none_or(|id| row["agent_id"] == id)
                            && row["expires_at_ms"].as_i64().is_none_or(|at| now < at)
                    });
                    let mut last_read = json!({"read_at_ms":read.read_at_ms,"grants":read.rows});
                    if show_incomplete && read.incomplete {
                        last_read["incomplete"] = json!(true);
                    }
                    module["last_read"] = last_read;
                }
            }
            let live = module["status"] == "ok";
            let Some(grants) = inventory_grants_mut(module) else {
                continue;
            };
            if live {
                self.inner.grant_revokes.observe_page(
                    &module_id,
                    catalog_order,
                    grants,
                    agent_id.is_some(),
                );
            }
            for grant in grants {
                pending.mark(&module_id, grant);
                name_holder(grant, &display_names);
            }
        }
        if let Some(reads) = denial_reads {
            reads.finish().await;
            self.join_denial_lines(&mut modules).await;
        }
        let read_at = self
            .join_fleet_permissions(
                runtime.as_ref(),
                &mut modules,
                permissions_fleet::PageRead {
                    kept,
                    agent_id,
                    devices_ready,
                    pending: &pending,
                    partial,
                },
            )
            .await?;
        if !no_bus && !bus_list_incomplete {
            for module in &mut modules {
                let id = module["module"].as_str().expect("inventory module id");
                if providers[id].fleet && providers[id].durable {
                    permissions_fleet::offer_all_computers(module);
                }
            }
        }
        for module in &mut modules {
            let module_id = module["module"]
                .as_str()
                .expect("inventory module id")
                .to_owned();
            if let Some(grants) = inventory_grants_mut(module) {
                for fields in grants.iter_mut().filter_map(Value::as_object_mut) {
                    let replies = fields
                        .get(email_scope::MEMBER)
                        .and_then(|scope| scope.get("recipients"))
                        .and_then(|recipients| recipients.get("kind"))
                        .and_then(Value::as_str)
                        == Some("replies");
                    if !show_email_scope || (replies && !show_email_replies) {
                        fields.remove(email_scope::MEMBER);
                    }
                }
                sign::project(grants, signs);
                self.inner.linked_row_warnings.project(&module_id, grants);
            }
        }
        // The size limit applies to the whole reply, including the version's
        // 64 hex digits, before deciding whether the caller has it already.
        let mut reply = json!({"version":"0".repeat(64)});
        reply["modules"] = Value::Array(modules);
        if show_went_back {
            let went_back =
            self.inner
                .store
                .lock()
                .await
                .as_ref()
                .map(|store| {
                    store.went_back_notice().map_err(|error| {
                        tracing::warn!(%error, "could not read went-back notice for permissions inventory");
                        store_failed("went-back notice could not be read", &error)
                    })
                })
                .transpose()?
                .flatten();
            if let Some(notice) = went_back {
                reply["went_back"] =
                    json!({"to_ms": notice.to_ms, "noticed_at_ms": notice.noticed_at_ms});
            }
        }
        if let Some(read_at) = read_at {
            reply["fleet_status_read_at_ms"] = json!(read_at);
        }
        if show_catalog_state && modules_missing {
            reply["catalog_incomplete"] = json!(true);
        }
        row_words::omit_for_size(&mut reply);
        let version = list_version(&mut reply)?;
        if since_version == Some(&version) {
            let fields = reply.as_object_mut().expect("inventory reply");
            fields.remove("modules");
            fields.remove("went_back");
            fields.insert("unchanged".into(), json!(true));
        }
        reply["version"] = version.into();
        Ok(reply)
    }
}

fn list_version(reply: &mut Value) -> Result<String, Refusal> {
    // A fresh read of identical rows is not an inventory change.
    let read_times: Vec<_> = reply["modules"]
        .as_array_mut()
        .expect("inventory modules")
        .iter_mut()
        .enumerate()
        .filter_map(|(index, module)| {
            Some((
                index,
                module
                    .get_mut("last_read")?
                    .as_object_mut()?
                    .remove("read_at_ms")?,
            ))
        })
        .collect();
    let canonical = match reply.get("went_back") {
        Some(notice) => {
            serde_jcs::to_vec(&json!({"modules": &reply["modules"], "went_back": notice}))
        }
        None => serde_jcs::to_vec(&reply["modules"]),
    }
    .map_err(|_| unavailable())?;
    for (index, time) in read_times {
        reply["modules"][index]["last_read"]["read_at_ms"] = time;
    }
    Ok(format!("{:x}", Sha256::digest(canonical)))
}
