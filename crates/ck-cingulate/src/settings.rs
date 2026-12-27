//! The one setting of Approvals: whether everyday approvals need "Verify it's you"
//! or only a tap. The daemon reads the person's file and hands over the value;
//! Approvals never opens the file. While the value isn't known, the check is needed.

use std::{
    path::PathBuf,
    sync::{Arc, LazyLock},
    time::Duration,
};

use cingulate_decode::Refusal;
use cortexkit_causes::Cause;
use serde::Serialize;
use serde_json::{json, Value};
use subc_client_rs::config::{
    parse_layer, ApplyKind, ConfigAvailability, ConfigDeclareRequest, ConfigError, ConfigLayer,
    ConfigReviewRefusal, ConfigReviewReply, ConfigReviewRequest, ConfigState, ConfigStatus,
    ConfigView, FieldChange, Layer, LayerValue, RecordedValue, Schema, ValidationContext,
};
use subc_protocol::session::{HealthReport, HealthStatus};

use crate::{causes, Handler, Stamp, DISPLAY_NAME, MODULE_ID};

pub(crate) const CAPABILITY: &str = "card-check-setting/v1";
/// The query for modules that check signed permissions themselves.
pub(crate) const QUERY: &str = "consent.card_check";
const MEMBER: &str = "card_check";
const PATH: &str = "/card_check";

const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_LONGEST: Duration = Duration::from_secs(30);

const UNREAD: &str = "Approvals can't read its settings, so everyday approvals ask you to verify it's you until it can. If this doesn't go away, run `ck module restart cingulate`";
const USER_ONLY: &str = "Only your own settings file can change this, not one of a project.";
const NOT_JSON: &str = "The settings file can't be read. Check it for a missing comma or bracket.";
const INVALID: &str = "card_check has to be \"tap\" or \"tap_and_check\".";
const UNKNOWN: &str = "Approvals has only the setting card_check. Remove everything else.";

/// What allowing an everyday card needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CardCheck {
    Tap,
    TapAndCheck,
}

#[derive(Default)]
pub(crate) struct Settings {
    state: State,
    retry: Option<tokio::task::AbortHandle>,
    waited: Option<Duration>,
}

#[derive(Default)]
enum State {
    /// The daemon hasn't answered since the start.
    #[default]
    Waiting,
    Read(CardCheck),
    /// The last try to read the settings failed.
    Unread(String),
}

impl Settings {
    pub(crate) fn card_check(&self) -> CardCheck {
        match self.state {
            State::Read(value) => value,
            State::Waiting | State::Unread(_) => CardCheck::TapAndCheck,
        }
    }

    fn next_wait(&mut self) -> Duration {
        let wait = self
            .waited
            .map_or(RETRY_FIRST, |waited| (waited * 2).min(RETRY_LONGEST));
        self.waited = Some(wait);
        wait
    }

    /// Add to the report that the settings can't be read. A store that fails too is
    /// the worse news, so its own sentence stays. Returns the reason for an app.
    pub(crate) fn annotate(&self, report: &mut HealthReport) -> Option<Cause> {
        let State::Unread(cause) = &self.state else {
            return None;
        };
        if report.status == HealthStatus::Ok {
            report.status = HealthStatus::Degraded;
        }
        let detail = format!("settings not read: {cause}");
        report.detail = Some(match report.detail.take() {
            Some(other) => format!("{other}; {detail}"),
            None => detail,
        });
        report.summary.get_or_insert_with(|| UNREAD.into());
        Some(causes::entry(causes::SETTINGS_UNREADABLE))
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        if let Some(retry) = self.retry.take() {
            retry.abort();
        }
    }
}

static SCHEMA: LazyLock<Schema> =
    LazyLock::new(|| Schema::new(declared_schema()).expect("the settings schema is valid"));

fn declared_schema() -> Value {
    let tap = json!({"value": CardCheck::Tap, "line": "Everyday approvals need a tap"});
    let check = json!({
        "value": CardCheck::TapAndCheck,
        "line": "Everyday approvals need you to verify it's you",
    });
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": DISPLAY_NAME,
        "type": "object",
        "additionalProperties": false,
        "unevaluatedProperties": false,
        "properties": {
            MEMBER: {
                "type": "string",
                "title": "Verify it's you for approvals",
                "description": "Choose whether a tap is enough when you allow something everyday, such as a website, a file or a command, or whether you verify it's you first. Saved secrets, your bots and everything else that always asks aren't affected.",
                "oneOf": [
                    {"const": CardCheck::Tap, "title": "Tap to approve"},
                    {"const": CardCheck::TapAndCheck, "title": "Verify it's you to approve"},
                ],
                "default": CardCheck::Tap,
                "x-ck-apply": ApplyKind::Live,
                "x-ck-layers": ["user"],
                "x-ck-level": "simple",
                "x-ck-bound": "raise_only",
                // From the looser value to the stricter one.
                "x-ck-ordering": [CardCheck::Tap, CardCheck::TapAndCheck],
                "x-ck-safety": {"open": tap, "balanced": tap, "careful": check, "locked": check},
            }
        }
    })
}

pub(crate) fn declaration() -> ConfigDeclareRequest {
    // The daemon needs the path even while the file doesn't exist.
    let user_file = PathBuf::from(cortexkit_store_types::resolve_config_home())
        .join("cortexkit")
        .join("cingulate.jsonc");
    ConfigDeclareRequest::new(declared_schema(), user_file.to_string_lossy(), vec![])
}

fn refusal(code: &str, path: &str, reason: &str) -> ConfigReviewRefusal {
    ConfigReviewRefusal::new(code, vec![path.into()], vec![reason.into()])
}

/// Check a change of the settings before it is made. Uses only what it is given.
pub(crate) fn review(request: ConfigReviewRequest) -> ConfigReviewReply {
    match reviewed(request) {
        Ok(change) => ConfigReviewReply::new(change.into_iter().collect(), vec![]),
        Err(refusal) => ConfigReviewReply::new(vec![], vec![refusal]),
    }
}

fn reviewed(request: ConfigReviewRequest) -> Result<Option<FieldChange>, ConfigReviewRefusal> {
    let mut layers = Vec::new();
    for snapshot in request.layers {
        let Some(bytes) = snapshot.bytes else {
            continue;
        };
        if snapshot.layer != ConfigLayer::User
            || snapshot.module_id != MODULE_ID
            || snapshot.project_id.is_some()
            || snapshot.workspace_id.is_some()
        {
            return Err(refusal("layer_forbidden", "", USER_ONLY));
        }
        let value = parse_layer(&bytes).map_err(|_| refusal("value_invalid", "", NOT_JSON))?;
        layers.push(LayerValue::new(Layer::User, value));
    }
    let settings = SCHEMA
        .review_tuple(&layers, &ValidationContext::new(MODULE_ID, None))
        .map_err(|error| {
            let code = serde_json::to_value(error.code).expect("refusal code serialization");
            refusal(
                code.as_str().unwrap_or("value_invalid"),
                &error.path,
                if error.path == PATH { INVALID } else { UNKNOWN },
            )
        })?;
    let source = |sources: &std::collections::BTreeMap<String, Layer>| {
        sources.get(PATH).copied().unwrap_or(Layer::Default)
    };
    let new = settings.effective[MEMBER].clone();
    let new_source = source(&settings.sources);
    let base = request.base.as_ref();
    let old = base.and_then(|view| view.effective.pointer(PATH));
    let old_source = base.map_or(Layer::Default, |view| source(&view.sources));
    if old == Some(&new) && old_source == new_source {
        return Ok(None);
    }
    let mut change = FieldChange::new(
        MODULE_ID,
        PATH,
        RecordedValue::new(old.cloned().unwrap_or(Value::Null)),
        RecordedValue::new(new),
        ApplyKind::Live,
    );
    change.old_source = old_source;
    change.new_source = new_source;
    Ok(Some(change))
}

/// The value in a delivered view, or why it can't be used.
fn read(view: &ConfigView) -> Result<CardCheck, &'static str> {
    if !matches!(
        view.status,
        ConfigStatus::Active | ConfigStatus::Pending | ConfigStatus::Unstamped
    ) {
        return Err("status_unknown");
    }
    // Only the person's own file may set this. A value from anywhere else says
    // nothing about what the person chose.
    if view
        .source_layers()
        .any(|(_, layer)| !matches!(layer.known_layer(), Some(Layer::Default | Layer::User)))
    {
        return Err("source_forbidden");
    }
    let members = view.effective.as_object().ok_or("not_object")?;
    if members.keys().any(|member| member != MEMBER) {
        return Err("member_unknown");
    }
    match members.get(MEMBER) {
        // Approved before this setting existed: the daemon says that the default
        // of the schema counts then.
        None => Ok(CardCheck::Tap),
        Some(value) => [CardCheck::Tap, CardCheck::TapAndCheck]
            .into_iter()
            .find(|known| *value == json!(known))
            .ok_or("value_invalid"),
    }
}

/// Only a module itself may ask, on a route of its own. The daemon's stamp says who
/// calls: a scope belongs to a session or an agent, and a paired device arrives
/// under the principal of the module that pairs devices.
pub(crate) fn admit_query(stamp: &Stamp) -> Result<(), Refusal> {
    let module = stamp.label().starts_with("reserved:")
        && stamp.scope.is_none()
        && stamp.carried_agent_id.is_empty()
        && !stamp.harness.starts_with("fed-")
        && !stamp.operator_surface
        && !stamp.sim_surface
        && stamp.operator_app.is_none();
    module.then_some(()).ok_or_else(|| stamp.refuse())
}

impl Handler {
    pub(crate) fn settings(&self) -> std::sync::MutexGuard<'_, Settings> {
        self.inner.settings.lock().expect("settings lock")
    }

    pub(crate) fn everyday_check(&self) -> bool {
        self.settings().card_check() == CardCheck::TapAndCheck
    }

    pub(crate) async fn settings_delivered(&self, view: &ConfigView) -> Result<(), Vec<String>> {
        if view.project_id.is_some() {
            // Approvals has no settings for a project, so this changes nothing.
            return Err(vec!["project_forbidden".into()]);
        }
        let value = read(view);
        self.settings_became(match value {
            Ok(value) => State::Read(value),
            Err(cause) => State::Unread(cause.into()),
        })
        .await;
        value.map(|_| ()).map_err(|cause| vec![cause.into()])
    }

    /// The daemon has no settings for Approvals, or can't be asked for them.
    pub(crate) async fn settings_state(&self, state: &ConfigState) {
        let (ConfigState::ConfigGated { view, refusal }
        | ConfigState::NotDeliveryTarget { view, refusal }
        | ConfigState::AnchorPending { view, refusal }) = state
        else {
            // A delivered view has been through `settings_delivered`.
            return;
        };
        // Otherwise the settings delivered last still count.
        if matches!(view, ConfigAvailability::NoApprovedConfig) {
            self.settings_became(State::Unread(refusal.code.clone()))
                .await;
        }
    }

    /// A question about the settings got no usable answer. The daemon tells of a
    /// change only once, so ask again.
    pub(crate) async fn settings_failed(&self, error: &ConfigError) {
        let cause = match error {
            // The module ends together with its connection.
            ConfigError::ConnectionClosed => return,
            ConfigError::Refused(refusal) => refusal.code.as_str(),
            ConfigError::Timeout => "timeout",
            _ => "protocol",
        };
        self.settings_became(State::Unread(cause.into())).await;
        self.reread_settings_later();
    }

    /// The daemon is too old to deliver settings.
    pub(crate) async fn settings_unsupported(&self) {
        if matches!(self.settings().state, State::Waiting) {
            self.settings_became(State::Unread("not_supported".into()))
                .await;
        }
    }

    async fn settings_became(&self, state: State) {
        // The setting changes only under this lock, so a store that is being opened
        // can't miss it, and no request sees half of the change.
        let store = self.inner.store.lock().await;
        let check = {
            let mut settings = self.settings();
            match (&settings.state, &state) {
                // One line per outage.
                (State::Unread(_), State::Unread(_)) => {}
                (_, State::Unread(cause)) => tracing::warn!(
                    %cause,
                    "settings can't be read; everyday approvals need the check until they can"
                ),
                (State::Unread(_), State::Read(_)) => tracing::info!("settings can be read again"),
                _ => {}
            }
            if matches!(state, State::Read(_)) {
                settings.waited = None;
                if let Some(retry) = settings.retry.take() {
                    retry.abort();
                }
            }
            settings.state = state;
            settings.card_check() == CardCheck::TapAndCheck
        };
        if let Some(store) = store.as_ref() {
            if let Err(error) = store.set_everyday_check(check) {
                // It counts for every answer already. The next tick tries again to
                // change the cards that apps show.
                self.store_health().failed_with(&error);
                self.store_health().suspect();
            }
            self.note_writes(store);
        }
    }

    fn reread_settings_later(&self) {
        let mut settings = self.settings();
        let first = settings.next_wait();
        let weak = Arc::downgrade(&self.inner);
        let task = tokio::spawn(async move {
            let mut wait = first;
            loop {
                tokio::time::sleep(wait).await;
                let Some(inner) = weak.upgrade() else { return };
                let handler = Handler { inner };
                if *handler.inner.stopping.borrow() || handler.access_runtime().reread_settings() {
                    return;
                }
                wait = handler.settings().next_wait();
            }
        });
        if let Some(earlier) = settings.retry.replace(task.abort_handle()) {
            earlier.abort();
        }
    }
}

#[cfg(test)]
mod tests;
