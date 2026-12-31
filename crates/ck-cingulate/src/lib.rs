#![forbid(unsafe_code)]

//! Consent lifecycle handler. The route stamp is the only identity input; card
//! operations authorize before doing any sweep, and notify only after commit.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::{ready, Future},
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use cingulate_decode::{
    card_features::{
        self, CONFIG_PLAN_FILES, FLOW_ENTRY_STATEMENTS, FLOW_INSTALL_FLEET_STATEMENTS,
        FLOW_INSTALL_GRANTS, SECRET_HOUR, SECRET_PROGRAM_INPUT, SECRET_SIGN_IN,
    },
    ConsentRequest, OptionGroup, Refusal, SandboxEscape, SignedBy,
};
use cingulate_store::{
    card_requester_name, requester_name, storage_descriptor, AnswerOutcome, ConfigPlanAnswerRoute,
    ConsentStore, ElicitationRecord, PersonCheck, PresenceProof, State, StorageDescriptor,
    PREFRONTAL_PRINCIPAL,
};
use cortexkit_causes::Causes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    config, BindDecision, ConnectionEnd, DrainNotice, HandlerOutcome, ModuleHandler, RequestCtx,
    RequestPools, RouteBindRequest, RouteCloseReason, RouteHandle,
};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ManagementOperation, ManagementOperationKind,
        ManifestProvenance, ModuleManifest, OperationDelivery, ProviderRole,
    },
    provider_declarations::ProviderDeclarations,
    session::{HealthAnswer, HealthReport},
    ModuleHelloAckBody, Principal,
};
use tokio::sync::{watch, Mutex};

mod access;
mod app_features;
pub mod build_info;
pub mod card_settled;
pub mod causes;
mod grant_card;
mod recovery_transfer;
pub use grant_card::computer_name;
mod secret_use;
mod settings;
pub use access::{AccessRuntime, DaemonAccessRuntime, NoticeResult, ScopeLife};
use secret_use::VAULT;
pub mod engram;
mod execution;
pub mod federated;
pub mod fleet_records;
mod grant_revoke;
pub use grant_revoke::GrantRevokePublisher;
mod history;
mod identity;
mod late_names;
pub use identity::EntorhinalResolver;
mod permissions;
mod permissions_deny_check;
mod permissions_email_scope;
mod permissions_fleet;
mod permissions_linked_rows;
mod permissions_list_warnings;
mod permissions_reports;
mod permissions_sign;
pub use permissions::{
    ModuleRefusal, PermissionsCallError, PermissionsCatalog, PermissionsRuntime,
};
#[cfg(test)]
mod operator_app_tests;
mod operator_summary;
mod option_grants;
mod own_cards;
mod pending_list;
use pending_list::Listed;
mod pending_watch;
#[cfg(test)]
mod person_notice_tests;
mod presence;
mod request_identity;
mod request_pools;
mod restore_here;
mod sign_in;
mod signature_list;
mod store_health;
mod transient_preview;
mod waiting_cards;
mod went_back;
mod winding_down;
mod worker_title;
pub use pending_watch::{WatchSink, ITEM_LIMIT_BYTES, MAX_BACKLOG, MAX_WATCHES, WATCH_PENDING};
pub use transient_preview::ChallengeSource;
pub use went_back::went_back_state_dir;

/// The module id the subc daemon registers. The backup catalog records the same
/// id, so Engram backs up the store of the module that actually wrote it.
pub const MODULE_ID: &str = "cingulate";
const DISPLAY_NAME: &str = "Approvals";

pub const OPERATIONS: [(&str, ManagementOperationKind); 33] = [
    ("presence.report", ManagementOperationKind::Mutate),
    ("presence.get", ManagementOperationKind::Query),
    ("presence.watch", ManagementOperationKind::Query),
    ("consent.request", ManagementOperationKind::Mutate),
    ("consent.get", ManagementOperationKind::Query),
    // A read: paired transports must not keep its reply, which holds the
    // preview text and the device's challenge.
    (transient_preview::OPEN, ManagementOperationKind::Query),
    (option_grants::PICKED, ManagementOperationKind::Query),
    ("consent.await", ManagementOperationKind::Query),
    ("consent.answers", ManagementOperationKind::Query),
    ("consent.ack", ManagementOperationKind::Mutate),
    ("consent.report_execution", ManagementOperationKind::Mutate),
    ("consent.report_unverified", ManagementOperationKind::Mutate),
    ("consent.withdraw", ManagementOperationKind::Mutate),
    ("consent.detach", ManagementOperationKind::Mutate),
    ("consent.release_inputs", ManagementOperationKind::Mutate),
    ("consent.answer", ManagementOperationKind::Mutate),
    ("consent.list_pending", ManagementOperationKind::Query),
    (WATCH_PENDING, ManagementOperationKind::Query),
    (history::HISTORY, ManagementOperationKind::Query),
    (history::DELETE, ManagementOperationKind::Mutate),
    ("consent.outcomes", ManagementOperationKind::Query),
    (settings::QUERY, ManagementOperationKind::Query),
    (app_features::QUERY, ManagementOperationKind::Query),
    (waiting_cards::QUERY, ManagementOperationKind::Query),
    (restore_here::QUERY, ManagementOperationKind::Query),
    ("permissions.list_all", ManagementOperationKind::Query),
    (permissions::REVOKE, ManagementOperationKind::Mutate),
    (
        permissions_reports::REMOVED,
        ManagementOperationKind::Mutate,
    ),
    (permissions_reports::GIVEN, ManagementOperationKind::Mutate),
    (went_back::SEEN, ManagementOperationKind::Mutate),
    (permissions_sign::PREPARE, ManagementOperationKind::Query),
    (
        fleet_records::SETTING_PUBLISH,
        ManagementOperationKind::Mutate,
    ),
    (
        fleet_records::RECORD_PUBLISH,
        ManagementOperationKind::Mutate,
    ),
];

/// Where a requester's card gets the agent it is about. The agent always comes
/// from the daemon's route stamp, never from the request body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SubjectAgent {
    /// The requester acts for an agent on every card: a stamp without one is refused.
    Carried,
    /// The requester acts for an agent when it files the card on that agent's
    /// scope (an agent's flow install); without one the card is the requester's own.
    FromScope,
    /// The card is always the requester's own.
    Never,
}

#[derive(Clone, Copy)]
struct RequesterAdmission {
    principal: &'static str,
    kinds: &'static [&'static str],
    agent: SubjectAgent,
}

// Every requester here needs its name in `cingulate_store::REQUESTER_NAMES`, which
// cards and notices show. Only `direct` has none: it is a legacy generic-consent
// caller without a stable human identity and must never be shown as a raw principal.
const REQUESTER_ADMISSIONS: &[RequesterAdmission] = &[
    RequesterAdmission {
        principal: "reserved:callosum",
        kinds: &["config_plan", "consent"],
        agent: SubjectAgent::Never,
    },
    RequesterAdmission {
        principal: "reserved:cerebellum",
        kinds: &["consent", "secret_use", "grant"],
        agent: SubjectAgent::Carried,
    },
    RequesterAdmission {
        principal: "reserved:claustrum",
        kinds: &[
            "vault_access",
            "vault_recovery_passkey",
            recovery_transfer::KIND,
            "grant",
            // Fleet statements only: a vault-filed card with any other
            // statement version is refused when its subject is built.
            "secret_use",
        ],
        agent: SubjectAgent::Never,
    },
    RequesterAdmission {
        principal: "reserved:plexus",
        kinds: &["consent", "grant"],
        agent: SubjectAgent::Carried,
    },
    RequesterAdmission {
        principal: "reserved:broca",
        kinds: &["consent"],
        agent: SubjectAgent::Carried,
    },
    RequesterAdmission {
        principal: "reserved:entorhinal",
        kinds: &["consent"],
        agent: SubjectAgent::Carried,
    },
    RequesterAdmission {
        principal: "reserved:colliculus",
        kinds: &["consent"],
        agent: SubjectAgent::Carried,
    },
    RequesterAdmission {
        principal: "reserved:astrocyte",
        kinds: &["consent"],
        agent: SubjectAgent::Never,
    },
    RequesterAdmission {
        principal: "reserved:engram",
        kinds: &["consent"],
        agent: SubjectAgent::Never,
    },
    RequesterAdmission {
        principal: "direct",
        kinds: &["consent"],
        agent: SubjectAgent::Never,
    },
    RequesterAdmission {
        principal: "reserved:basal",
        kinds: &["flow_decision", "flow_install", "package"],
        agent: SubjectAgent::Never,
    },
    RequesterAdmission {
        principal: PREFRONTAL_PRINCIPAL,
        kinds: &["flow_install", "package", "consent"],
        agent: SubjectAgent::FromScope,
    },
    RequesterAdmission {
        principal: "reserved:aft",
        kinds: &[
            "tool_permission",
            "macos_permission",
            "secret_use",
            "consent",
            "sandbox_escape",
        ],
        agent: SubjectAgent::Never,
    },
];

fn requester_admission(principal: &str) -> Option<&'static RequesterAdmission> {
    REQUESTER_ADMISSIONS
        .iter()
        .find(|admission| admission.principal == principal)
}

/// Two modules file ordinary cards whose approval reaches far. Agent Coordination's
/// lets a program read and change every message of every agent; Connected Devices'
/// can bring back permissions that somebody took away.
fn needs_checked_allows(stamp: &Stamp, kind: &str) -> bool {
    kind == "consent" && matches!(stamp.label(), PREFRONTAL_PRINCIPAL | "reserved:callosum")
}

/// Whether every option that allows something asks for "Verify it's you", on the card
/// or on each such option.
fn allows_are_checked(request: &ConsentRequest) -> bool {
    request.require_presence == Some(true)
        || request
            .options
            .iter()
            .filter(|option| option.effect != "decline")
            .all(|option| option.require_presence)
}

// Connected Devices (Callosum) uses these declarations to grant paired clients
// access. Callosum owns the v1 phone-operation schema used here.
#[derive(Serialize)]
struct CallosumDeclarations {
    version: u8,
    phone_operations: Vec<CallosumPhoneOperation>,
}

#[derive(Serialize)]
struct CallosumPhoneOperation {
    surface: CallosumSurface,
    name: &'static str,
    audience: &'static [CallosumAudience],
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum CallosumSurface {
    Management,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum CallosumAudience {
    Phone,
    App,
}

/// An operation that a paired phone or app may call. The page where a person
/// chooses what a device may do shows `title` and `description` for it.
struct PairedOperation {
    name: &'static str,
    audience: &'static [CallosumAudience],
    title: &'static str,
    description: &'static str,
}

const PHONE_AND_APP: &[CallosumAudience] = &[CallosumAudience::Phone, CallosumAudience::App];

const PAIRED_OPERATIONS: [PairedOperation; 15] = [
    PairedOperation {
        name: "consent.answer",
        audience: PHONE_AND_APP,
        title: "Answer approval requests",
        description: "Allow or decline what a card asks for.",
    },
    PairedOperation {
        name: "consent.get",
        audience: PHONE_AND_APP,
        title: "Open an approval request",
        description: "Read one card with everything it asks for.",
    },
    PairedOperation {
        name: transient_preview::OPEN,
        audience: PHONE_AND_APP,
        title: "Read a temporary preview",
        description: "See text that a card keeps only until you answer, such as an email draft.",
    },
    PairedOperation {
        name: option_grants::PICKED,
        audience: PHONE_AND_APP,
        title: "See what your picks allow",
        description: "Read the permissions for what you selected on a card, before you sign them.",
    },
    PairedOperation {
        name: "consent.list_pending",
        audience: PHONE_AND_APP,
        title: "See approval requests",
        description: "List the cards that wait for your answer.",
    },
    PairedOperation {
        name: WATCH_PENDING,
        audience: PHONE_AND_APP,
        title: "Follow approval requests",
        description: "Notice when a card is added, changes or closes.",
    },
    PairedOperation {
        name: history::HISTORY,
        audience: PHONE_AND_APP,
        title: "See the history of answers",
        description: "Read what was asked, who answered, when and from which device.",
    },
    PairedOperation {
        name: history::DELETE,
        audience: PHONE_AND_APP,
        title: "Delete the history of answers",
        description: "Empty the list of past answers after you verify it's you.",
    },
    PairedOperation {
        name: "permissions.list_all",
        audience: PHONE_AND_APP,
        title: "See permissions",
        description: "List what modules, automations and Fonsos may do until you revoke it.",
    },
    PairedOperation {
        name: permissions::REVOKE,
        audience: PHONE_AND_APP,
        title: "Revoke permissions",
        description: "Take back a permission after you confirm it.",
    },
    PairedOperation {
        name: went_back::SEEN,
        audience: PHONE_AND_APP,
        title: "Mark the permissions notice as seen",
        description: "Say you've seen that your permissions may be from an older backup.",
    },
    PairedOperation {
        name: permissions_sign::PREPARE,
        audience: PHONE_AND_APP,
        title: "Prepare a permission to sign",
        description: "Read what you sign to confirm a permission or to allow something again.",
    },
    PairedOperation {
        name: fleet_records::SETTING_PUBLISH,
        audience: PHONE_AND_APP,
        title: "Change shared settings",
        description: "Send a setting that you signed to all your computers.",
    },
    PairedOperation {
        name: fleet_records::RECORD_PUBLISH,
        audience: PHONE_AND_APP,
        title: "Send signed permissions",
        description: "Send what you signed on the Permissions page or while installing to all your computers.",
    },
    PairedOperation {
        name: "presence.report",
        audience: &[CallosumAudience::Phone],
        title: "Report that this phone is in use",
        description: "Help CortexKit choose the device for a notification. It allows nothing else.",
    },
];

fn provider_declarations() -> ProviderDeclarations {
    let callosum = CallosumDeclarations {
        version: 1,
        phone_operations: PAIRED_OPERATIONS
            .iter()
            .map(|operation| CallosumPhoneOperation {
                surface: CallosumSurface::Management,
                name: operation.name,
                audience: operation.audience,
            })
            .collect(),
    };
    let Value::Object(declaration) = serde_json::to_value(callosum).expect("serialize Callosum v1")
    else {
        unreachable!("Callosum declarations serialize as an object");
    };
    ProviderDeclarations::from([("callosum".to_owned(), declaration)])
}

pub fn manifest() -> ModuleManifest {
    manifest_with_provenance(build_info::build_provenance())
}

fn manifest_with_provenance(provenance: ManifestProvenance) -> ModuleManifest {
    let builder = ModuleManifest::builder(MODULE_ID, env!("CARGO_PKG_VERSION"))
        .provenance(Some(provenance))
        .module_name(Some("Cingulate".into()))
        .expect("valid module name")
        .display_name(Some(DISPLAY_NAME.into()))
        .expect("valid display name")
        // Alfonso Desktop's Settings page shows this Lucide icon beside Approvals.
        .icon("shield-check")
        .expect("valid icon name")
        .hosts_third_party_code(false)
        .provider_declarations(Some(provider_declarations()))
        .registration_channel(true)
        .capabilities(Some(CapabilityDeclarations {
            provides: vec![
                "presence/v1".into(),
                "doctor/v1".into(),
                subc_protocol::peer::OPERATOR_APP_CAPABILITY.into(),
                subc_protocol::peer::PEER_BUILD_CAPABILITY.into(),
                // Cingulate takes a project only from a session scope's stamp,
                // never from the connection, so the daemon needn't fill one.
                subc_protocol::scope::BIND_NO_PROJECT_CAPABILITY.into(),
                winding_down::CAPABILITY.into(),
                "consent/v1".into(),
                "agent-run-scopes/v1".into(),
                "consent-card-text/v1".into(),
                "card-words/v1".into(),
                "folder-choice/v1".into(),
                "consent-card-explanations/v1".into(),
                "consent-option-group/v1".into(),
                "consent-single-use/v1".into(),
                "consent-card-picks/v1".into(),
                "card-pick-layers/v1".into(),
                "card-presence/v1".into(),
                "card-no-answer/v1".into(),
                "card-applies-to/v1".into(),
                sign_in::CAPABILITY.into(),
                sign_in::CAPABILITY_V2.into(),
                sign_in::ASKED_BY_CAPABILITY.into(),
                "answer-uptime/v1".into(),
                "card-requester-colliculus/v1".into(),
                "card-requester-astrocyte/v1".into(),
                "card-requester-engram/v1".into(),
                "card-requester-callosum/v1".into(),
                "card-requester-prefrontal/v1".into(),
                "consent-outcomes-late/v1".into(),
                "consent-no-expiry/v1".into(),
                "secret-use-approval/v1".into(),
                "secret-use-envelope/v1".into(),
                "secret-use-statement-fleet/v1".into(),
                "vault-access-approval/v1".into(),
                "vault-recovery-passkey/v1".into(),
                "grant-card/v1".into(),
                "grant-card-alternatives/v1".into(),
                "grant-card-batch/v1".into(),
                // Such a card holds up to 64 records. Earlier versions refuse more
                // than 32, so a filer waits for this.
                "grant-card-batch-64/v1".into(),
                // An app checks for this before it asks the person to verify who
                // they are, since not every computer is updated at the same time.
                signature_list::CAPABILITY.into(),
                "grant-payload-v2/v1".into(),
                "grant-secrets/v1".into(),
                // Both signed forms of a secret's use accept a port or an IP address.
                // The vault waits for this before it sends such a rule.
                "secret-rule-port/v1".into(),
                // "For an hour" can count from the person's yes on a computer that shares
                // permissions. The vault waits for this before it offers it.
                "secret-hour/v1".into(),
                "secret-program-input/v1".into(),
                // The same for a permission of a Fonso on all its chats: the device builds
                // its record at the yes. The vault waits for this before it files one.
                "grant-hour/v1".into(),
                // A permission for a saved login may also cover pressing the sign-in
                // button. The vault waits for this before it files one.
                "secret-sign-in/v1".into(),
                // A permission may name an email address, a domain or a website.
                // A guard waits for this before it files a card with one.
                "grant-places/v1".into(),
                "grant-subject-names/v1".into(),
                "fleet-setting-publish/v1".into(),
                fleet_records::SETTING_LIST_CAPABILITY.into(),
                "config-plan-local/v1".into(),
                "config-plan-files/v1".into(),
                "config-plan-no-expiry/v1".into(),
                "config-plan-texts/v1".into(),
                "config-plan-authors/v1".into(),
                "config-plan-decline-does/v1".into(),
                "consent-get-by-key/v1".into(),
                // `consent.withdraw` takes `reason: "person_stopped"`. Earlier versions
                // refuse that and leave the card open, so a filer waits for this.
                "withdraw-person-stopped/v1".into(),
                own_cards::CAPABILITY.into(),
                "consent-take-over/v1".into(),
                "sandbox-escape-approval/v1".into(),
                "sandbox-escape-always/v1".into(),
                "sandbox-escape-card-presence/v1".into(),
                "sandbox-escape-partly-read/v1".into(),
                "sandbox-escape-command-note/v1".into(),
                "consent-config-plan/v1".into(),
                "flow-install-secrets/v1".into(),
                "flow-install-entry-statements/v1".into(),
                "flow-install-fleet-statements/v1".into(),
                "flow-install-grants/v1".into(),
                "transient-preview/v1".into(),
                "transient-preview-once/v1".into(),
                OPTION_PRESENCE_CAPABILITY.into(),
                option_grants::CAPABILITY.into(),
                option_grants::TAP_KEYS_CAPABILITY.into(),
                option_grants::OWN_APP_KEYS_CAPABILITY.into(),
                "scope-workdir/v1".into(),
                "scope-federated/v1".into(),
                // Revoke events carry `check: "device"` after a passed device check.
                permissions_deny_check::CAPABILITY.into(),
                // Without an installed message bus, no removal stays queued, so
                // holders need not wait for queued removals after a start.
                "grant-revoke-without-bus/v1".into(),
                permissions::LAST_READ_CAPABILITY.into(),
                // Incomplete listings and last_read are served only to readers
                // that declare incomplete-permissions.
                permissions::INCOMPLETE_CAPABILITY.into(),
                // Shared rows say beforehand whether they can be removed on all
                // computers (`fleet.revoke_all`).
                permissions::REVOKE_ALL_CAPABILITY.into(),
                permissions_linked_rows::CAPABILITY.into(),
                went_back::CAPABILITY.into(),
                SERVED_TIME_CAPABILITY.into(),
                // The vault may call `consent.detach` for its cards about a saved secret.
                "consent-detach-vault/v1".into(),
                // So may every other module that files a `secret_use` card.
                "consent-detach-secret-use/v1".into(),
                settings::CAPABILITY.into(),
                history::CAPABILITY.into(),
                permissions_reports::REMOVALS_CAPABILITY.into(),
                permissions_reports::GIVEN_CAPABILITY.into(),
                fleet_records::PUBLISH_NAMES_CAPABILITY.into(),
                app_features::CAPABILITY.into(),
                recovery_transfer::CAPABILITY.into(),
                waiting_cards::CAPABILITY.into(),
                // A card's `target.id` names the plugin or service for its picture.
                "card-target-id/v1".into(),
                // A module lists permissions that wait for the check, and shared
                // denials, only where this stands.
                permissions_sign::CAPABILITY.into(),
                permissions_sign::LINE_CAPABILITY.into(),
            ],
            requires: vec![],
            must_never_reach: vec![],
        }))
        .provides(vec![ProviderRole::ManagementSurface {
            operations: OPERATIONS
                .into_iter()
                .map(|(name, kind)| ManagementOperation {
                    name: name.into(),
                    kind,
                    description: PAIRED_OPERATIONS
                        .iter()
                        .find(|operation| operation.name == name)
                        .map(|operation| operation.description.into()),
                })
                .collect(),
            config_schema: json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }])
        // Watches stream until unsubscribe, route close or module shutdown.
        .operation_delivery(BTreeMap::from([
            (WATCH_PENDING.to_owned(), OperationDelivery::WATCH),
            ("presence.watch".to_owned(), OperationDelivery::WATCH),
        ]))
        .confirm_operations(Some(vec![permissions::REVOKE.into()]))
        .operation_title(permissions_reports::REMOVED, "Report revoked permissions")
        .expect("a served operation with a valid title")
        .operation_title(permissions_reports::GIVEN, "Report permissions given")
        .expect("a served operation with a valid title");
    PAIRED_OPERATIONS
        .iter()
        .fold(builder, |builder, operation| {
            builder
                .operation_title(operation.name, operation.title)
                .expect("a served operation with a valid title")
        })
        .build()
}

/// Requester, session and subject identity taken from the daemon's route bind,
/// never from a consent request body.
#[derive(Debug, Default, Clone)]
pub struct Stamp {
    pub scope: Option<subc_protocol::scope::ScopeStamp>,
    pub harness: String,
    pub principal: Option<String>,
    pub bind_session: String,
    pub carried_agent_id: String,
    pub operator_surface: bool,
    /// Verified local app identifier supplied only by the daemon's peer stamp.
    pub operator_app: Option<String>,
    /// Whether the daemon marked this connection as a verified production build.
    pub production_peer_build: bool,
    pub sim_surface: bool,
}

impl Stamp {
    pub fn from_principal(principal: Option<&Principal>) -> Self {
        let principal = principal.map(|principal| match principal {
            Principal::Direct => "direct".to_owned(),
            Principal::Unverified => "unverified".to_owned(),
            Principal::Reserved { module_id } => format!("reserved:{module_id}"),
        });
        Self {
            operator_surface: false,
            principal,
            ..Self::default()
        }
    }

    pub fn from_bind(req: &RouteBindRequest) -> Self {
        let mut stamp = Self::from_principal(req.principal.as_ref());
        stamp.scope = req.scope.clone();
        stamp.harness = req.identity.harness.clone();
        stamp.operator_app = req.peer.operator_app.as_ref().map(|app| app.app.clone());
        if let Some(scope) = &req.scope {
            // A scope reference can be reused for a new session. Including its
            // owner and epoch prevents that session from reading the previous session's cards.
            stamp.bind_session =
                serde_json::to_string(&(&scope.owner, &scope.scope_ref, scope.scope_epoch))
                    .expect("scope identity serialization");
            stamp.carried_agent_id = scope.attributes.agent_id.clone().unwrap_or_default();
        }
        stamp.operator_surface = (stamp.label() == "reserved:callosum"
            && (stamp.harness.starts_with("fed-phone:") || stamp.harness.starts_with("fed-app:")))
            || stamp.operator_app.is_some();
        // Simulators can read the permissions inventory, but cannot narrow grants
        // or answer cards. Keep this separate from consent's operator authority.
        stamp.sim_surface =
            stamp.label() == "reserved:callosum" && req.identity.harness.starts_with("fed-sim:");
        if req
            .scope
            .as_ref()
            .is_some_and(|scope| scope.kind == subc_protocol::scope::ScopeKind::Federated)
        {
            // A federated route never inherits local operator or harness authority.
            stamp.carried_agent_id.clear();
            stamp.operator_app = None;
            stamp.operator_surface = false;
            stamp.sim_surface = false;
            if let Ok(Some(facts)) = federated::facts(&stamp) {
                let class = facts.peer_class;
                if stamp.label() == "reserved:callosum" {
                    stamp.operator_surface = matches!(
                        class,
                        subc_protocol::scope::FederatedPeerClass::Phone
                            | subc_protocol::scope::FederatedPeerClass::App
                    );
                    stamp.sim_surface = class == subc_protocol::scope::FederatedPeerClass::Sim;
                }
            }
        }
        // Production is a phone build attestation, not a paired App's key proof.
        stamp.production_peer_build = stamp.paired_app_device().is_none()
            && req.peer_build() == Some(subc_protocol::BUILD_CLASS_PRODUCTION);
        stamp
    }

    fn label(&self) -> &str {
        self.principal.as_deref().unwrap_or("absent")
    }
    fn answering_device(&self) -> Option<&str> {
        if self.label() != "reserved:callosum" {
            return None;
        }
        if let Ok(Some(facts)) = federated::facts(self) {
            return Some(&facts.peer_fingerprint);
        }
        let (class, fingerprint) = self.harness.strip_prefix("fed-")?.split_once(':')?;
        // Callosum names the computer class `computer`; builds before that rename
        // stamp `mac`, so both are read until no computer runs one.
        (matches!(class, "phone" | "app" | "sim" | "computer" | "mac")
            && cingulate_decode::lowercase_hex(fingerprint, 32))
        .then_some(fingerprint)
    }

    fn paired_phone_device(&self) -> Option<&str> {
        if let Ok(Some(facts)) = federated::facts(self) {
            return (self.label() == "reserved:callosum"
                && facts.peer_class == subc_protocol::scope::FederatedPeerClass::Phone)
                .then_some(facts.peer_fingerprint.as_str());
        }
        let fingerprint = self.harness.strip_prefix("fed-phone:")?;
        (self.label() == "reserved:callosum" && cingulate_decode::lowercase_hex(fingerprint, 32))
            .then_some(fingerprint)
    }

    fn paired_app_device(&self) -> Option<&str> {
        let app = match federated::facts(self).ok()? {
            Some(facts) => facts.peer_class == subc_protocol::scope::FederatedPeerClass::App,
            None => self.harness.starts_with("fed-app:"),
        };
        app.then(|| self.answering_device()).flatten()
    }

    /// The device a temporary-preview challenge is bound to: the paired
    /// route's device fingerprint, or the verified local app on an operator
    /// app route. Other routes cannot open a preview.
    fn preview_device(&self) -> Option<String> {
        if let Some(device) = self.answering_device() {
            return Some(format!("paired:{device}"));
        }
        self.operator_app
            .as_ref()
            .filter(|_| self.operator_surface)
            .map(|app| format!("operator_app:{app}"))
    }

    fn paired_answering_device(&self) -> Option<&str> {
        self.paired_phone_device()
            .or_else(|| self.paired_app_device())
    }

    fn config_plan_answer_route(&self) -> Option<ConfigPlanAnswerRoute<'_>> {
        if self.is_alfonso_desktop() {
            Some(ConfigPlanAnswerRoute::LocalDesktop)
        } else {
            self.paired_answering_device()
                .map(ConfigPlanAnswerRoute::Paired)
        }
    }

    fn quick_session(&self) -> bool {
        self.scope.as_ref().is_some_and(|scope| {
            scope.kind == subc_protocol::scope::ScopeKind::Head
                && scope.attributes.agent_id.is_none()
        })
    }

    fn sandbox_escape_agent(&self) -> Option<(&str, bool)> {
        use subc_protocol::scope::ScopeKind;
        let scope = self.scope.as_ref()?;
        let (agent, worker) = match scope.kind {
            ScopeKind::Worker => (scope.attributes.on_behalf_of_agent.as_deref()?, true),
            ScopeKind::Federated => return None,
            _ => (scope.attributes.agent_id.as_deref()?, false),
        };
        (!agent.trim().is_empty()).then_some((agent, worker))
    }

    fn card_visible(&self, record: &ElicitationRecord, params: &Value) -> bool {
        if let Some(grant) = &record.request.grant {
            return self.grant_card_visible(params, false, false)
                && grant_card_variants_visible(params, grant.alternatives(), grant.batch())
                && grant.payloads().is_ok_and(|payloads| {
                    self.grant_card_visible(
                        params,
                        payloads
                            .iter()
                            .any(cingulate_grant::GrantPayload::requires_groups_feature),
                        payloads
                            .iter()
                            .any(cingulate_grant::GrantPayload::requires_secrets_feature),
                    )
                });
        }
        if record.request.vault_access.is_some() {
            return self.vault_access_visible(params);
        }
        if record.request.vault_recovery_passkey.is_some() {
            return self.vault_recovery_passkey_visible(params);
        }
        if record.request.vault_recovery_transfer.is_some() {
            return self.transfer_visible(record, params);
        }
        if record
            .request
            .secret_use
            .as_ref()
            .is_some_and(|body| body.fleet_member_id().ok().flatten().is_some())
            && !feature_declared(params, secret_use::FEATURE)
        {
            return false;
        }
        self.kind_visible(
            record.request.is_secret_card(),
            record.request.kind == "config_plan",
            record.request.sandbox_escape.is_some(),
            params,
        ) && flow_entry_statements_visible(&record.request, params)
            && flow_install_grants_visible(&record.request, params)
            && !flow_install_fleet_reader_missing(&record.request, params)
            && transient_preview_visible(&record.request, params)
    }

    fn is_alfonso_desktop(&self) -> bool {
        self.label() == "direct"
            && self.scope.is_none()
            && !self.harness.starts_with("fed-")
            && self.operator_app.as_deref() == Some("alfonso-desktop")
    }

    fn verified_phone_presence(&self, params: &Value) -> bool {
        params.get("userPresence").and_then(Value::as_str) == Some("verified")
            && self.paired_phone_device().is_some()
            && self.production_peer_build
    }

    fn vault_access_visible(&self, params: &Value) -> bool {
        (self.is_alfonso_desktop() || self.is_paired_vault_approver())
            && feature_declared(params, "vault-access-approval")
    }

    fn vault_recovery_passkey_visible(&self, params: &Value) -> bool {
        (self.is_alfonso_desktop() || self.is_paired_vault_approver())
            && feature_declared(params, card_features::VAULT_RECOVERY_PASSKEY)
    }

    fn grant_card_visible(
        &self,
        params: &Value,
        requires_groups: bool,
        requires_secrets: bool,
    ) -> bool {
        self.is_vault_statement_approver()
            && feature_declared(params, "grant-card")
            && (!requires_groups || feature_declared(params, "grant-card-groups"))
            && (!requires_secrets || feature_declared(params, "grant-card-secrets"))
    }

    fn is_paired_vault_approver(&self) -> bool {
        self.paired_app_device().is_some()
            || (self.production_peer_build && self.paired_phone_device().is_some())
    }

    fn is_vault_statement_approver(&self) -> bool {
        self.is_alfonso_desktop() || self.paired_answering_device().is_some()
    }

    // The change log retains these same flags even after the card is deleted.
    fn kind_visible(
        &self,
        secret_card: bool,
        config_plan: bool,
        sandbox_escape: bool,
        params: &Value,
    ) -> bool {
        if sandbox_escape {
            // Reading needs a renderer for the full command, not answer authority.
            return feature_declared(params, card_features::SANDBOX_ESCAPE);
        }
        if config_plan {
            return self.config_plan_answer_route().is_some()
                && feature_declared(params, card_features::CONFIG_PLAN);
        }
        // The same flags are available when replaying a watch after a card has been removed.
        !secret_card
            || (self.is_vault_statement_approver()
                && feature_declared(params, card_features::SECRET_USE))
    }

    fn can_answer_card(&self, record: &ElicitationRecord, params: &Value) -> bool {
        self.card_visible(record, params)
            && (record.request.sandbox_escape.is_none()
                || self.is_alfonso_desktop()
                || self.paired_answering_device().is_some())
    }

    /// An update cannot make a route eligible to answer a card that it cannot approve.
    fn answer_route_eligible(&self, record: &ElicitationRecord) -> bool {
        let request = &record.request;
        if let Some(grant) = &request.grant {
            return self.is_vault_statement_approver() && grant.payloads().is_ok();
        }
        if request.vault_access.is_some() || request.vault_recovery_passkey.is_some() {
            return self.is_alfonso_desktop() || self.is_paired_vault_approver();
        }
        if request.sandbox_escape.is_some() {
            return self.is_alfonso_desktop() || self.paired_answering_device().is_some();
        }
        if request.kind == "config_plan" {
            return self.config_plan_answer_route().is_some();
        }
        !request.is_secret_card() || self.is_vault_statement_approver()
    }
    fn owner(&self) -> String {
        if self.label() == "reserved:callosum" {
            return json!([self.label(), ""]).to_string();
        }
        if let Ok(Some(facts)) = federated::facts(self) {
            if let Ok(session) = federated::session(facts) {
                return json!([self.label(), session]).to_string();
            }
        }
        json!([self.label(), self.bind_session]).to_string()
    }
    fn allowed_kind(&self) -> Option<&'static [&'static str]> {
        requester_admission(self.label()).map(|admission| admission.kinds)
    }
    fn admits_kind(&self, kind: &str) -> bool {
        self.allowed_kind()
            .is_some_and(|kinds| kinds.contains(&kind))
    }
    fn refuse(&self) -> Refusal {
        Refusal::new(
            "elicitation_requester_refused",
            format!("requester {} is refused", self.label()),
        )
    }
    fn authorize_owner(&self) -> Result<(), Refusal> {
        self.allowed_kind().map(|_| ()).ok_or_else(|| self.refuse())
    }
}

#[async_trait]
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
    async fn sleep_until(&self, ms: i64);
}

pub struct SystemClock;
#[async_trait]
impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64
    }
    async fn sleep_until(&self, ms: i64) {
        tokio::time::sleep(Duration::from_millis(
            ms.saturating_sub(self.now_ms()).max(0) as u64,
        ))
        .await;
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAgent {
    pub name: Option<String>,
    pub retired: bool,
}
#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, agent_id: &str) -> Result<Option<ResolvedAgent>, String>;

    /// Display names only. A missing name in the history says nothing about
    /// whether a Fonso may file a card.
    async fn history_names(&self, ids: BTreeSet<String>) -> BTreeMap<String, String> {
        identity::resolve_names(self, ids, name_deadline()).await
    }

    /// Best-effort display name for a daemon-stamped project id; not an authorization input.
    async fn project_name(&self, _project_id: &str) -> Option<String> {
        None
    }

    /// Best-effort display names keyed by the exact project roots in a permission.
    async fn project_names_by_root(&self, _roots: BTreeSet<String>) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
}

fn name_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + access::NAMES_TIMEOUT
}

pub struct UnavailableResolver;
#[async_trait]
impl Resolver for UnavailableResolver {
    async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
        Ok(None)
    }
}

/// Runs once after await registration, with no store lock or transaction open.
#[async_trait]
pub trait AwaitHook: Send + Sync {
    async fn after_register(&self, handler: &Handler, id: &str);
}

pub struct Options {
    pub clock: Arc<dyn Clock>,
    /// Override revoke ID randomness for tests and sample generators.
    pub revoke_id_source: Option<cingulate_store::RevokeIdSource>,
    /// The smallest id or position to give out next; the wall clock if unset.
    /// Sample generators use 0 to get small, reproducible numbers.
    pub number_floor: Option<cingulate_store::NumberFloor>,
    /// Override this computer's suspend-inclusive uptime source.
    pub uptime_clock: Option<cingulate_store::UptimeClock>,
    pub resolver: Arc<dyn Resolver>,
    pub await_hook: Option<Arc<dyn AwaitHook>>,
    pub sweep_timer: bool,
    pub data_home: String,
    /// Home folder to abbreviate on permission cards. Not used to match grants.
    pub home: Option<String>,
    /// Folder outside the data folder for the went-back mark file. Production
    /// passes `went_back_state_dir()`; `None` (the default) leaves mark writing
    /// off so tests never touch a real user state folder.
    pub went_back_dir: Option<std::path::PathBuf>,
    /// Change-log rows the store keeps for consent.watch_pending replays.
    pub change_log_rows: i64,
}
impl Default for Options {
    fn default() -> Self {
        let data_home = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| {
            format!("{}/.local/share", std::env::var("HOME").unwrap_or_default())
        });
        Self {
            clock: Arc::new(SystemClock),
            revoke_id_source: None,
            number_floor: None,
            uptime_clock: None,
            resolver: Arc::new(UnavailableResolver),
            await_hook: None,
            sweep_timer: true,
            data_home,
            home: None,
            went_back_dir: None,
            change_log_rows: cingulate_store::CHANGE_LOG_ROWS,
        }
    }
}

/// The longest time a caller waits, measured apart from the wall clock: that can
/// be set back while the caller waits, and its deadline then lies hours ahead.
struct BoundedWait(tokio::time::Instant);
impl BoundedWait {
    fn new(timeout_ms: i64) -> Self {
        Self(tokio::time::Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64))
    }
    fn is_over(&self) -> bool {
        tokio::time::Instant::now() >= self.0
    }
    async fn end(&self) {
        tokio::time::sleep_until(self.0).await;
    }
}

struct Waiter {
    deadline: i64,
    wake: watch::Sender<()>,
}
#[derive(Default)]
struct Waiters {
    next: u64,
    cards: HashMap<String, HashMap<u64, Waiter>>,
}
struct Registration {
    inner: Arc<Inner>,
    id: String,
    token: u64,
}
impl Drop for Registration {
    fn drop(&mut self) {
        let mut waiters = self.inner.waiters.lock().expect("waiter lock");
        if let Some(card) = waiters.cards.get_mut(&self.id) {
            card.remove(&self.token);
            if card.is_empty() {
                waiters.cards.remove(&self.id);
            }
        }
    }
}

struct Inner {
    access_runtime: StdMutex<Arc<dyn AccessRuntime>>,
    permissions_runtime: StdMutex<Arc<dyn PermissionsRuntime>>,
    email_scope_warnings: permissions_email_scope::Warnings,
    linked_row_warnings: permissions_linked_rows::Warnings,
    module_warnings: permissions_fleet::ModuleWarnings,
    permissions_list_warnings: permissions_list_warnings::Warnings,
    denial_records: permissions::DenialRecordCache,
    grant_revokes: grant_revoke::State,
    fleet_status_read_at_ms: StdMutex<Option<i64>>,
    fleet_records: fleet_records::State,
    notice_delivery: access::NoticeDelivery,
    execution_maintenance: Mutex<execution::Maintenance>,
    access_maintenance: Mutex<access::Maintenance>,
    options: Options,
    store: Mutex<Option<ConsentStore>>,
    /// Held only to read or set it, never while the store works, so that a slow
    /// store can't delay a health report.
    store_health: StdMutex<store_health::StoreHealth>,
    /// This computer's id, from the daemon's hello. The Permissions page marks its row.
    machine_id: StdMutex<Option<String>>,
    waiters: StdMutex<Waiters>,
    routes: StdMutex<HashMap<RouteHandle, Stamp>>,
    timer: StdMutex<Option<tokio::task::AbortHandle>>,
    retry: StdMutex<Option<tokio::task::AbortHandle>>,
    bus_task: StdMutex<Option<tokio::task::AbortHandle>>,
    bus_metrics: card_settled::Metrics,
    /// The store connection's write count at the last check; see `note_writes`.
    writes: AtomicU64,
    history_generation: AtomicU64,
    /// Ticks after any store write, waking open watches to read the change log.
    changes: watch::Sender<()>,
    late_names: StdMutex<late_names::LateNames>,
    /// Ticks when a name that an app didn't get can be read; ends open watches.
    names_found: watch::Sender<()>,
    /// Set once the module is stopping; open watches end and new ones are refused.
    stopping: watch::Sender<bool>,
    /// Calls that a restart lets finish; see `winding_down`.
    unfinished_calls: watch::Sender<usize>,
    watch_slots: Arc<tokio::sync::Semaphore>,
    presence: StdMutex<BTreeMap<String, cortexkit_presence::Device>>,
    presence_changes: watch::Sender<()>,
    /// Temporary preview text and challenges, in memory only; see
    /// `transient_preview`.
    previews: StdMutex<transient_preview::Previews>,
    unlisted: pending_list::Unlisted,
    settings: StdMutex<settings::Settings>,
    /// What apps have just named, until it's in the store.
    named_features: StdMutex<app_features::Named>,
    went_back: went_back::State,
}
impl Drop for Inner {
    fn drop(&mut self) {
        for task in [&self.timer, &self.retry, &self.bus_task] {
            if let Some(task) = task.lock().expect("task lock").take() {
                task.abort();
            }
        }
    }
}

#[derive(Clone)]
pub struct Handler {
    inner: Arc<Inner>,
}
type Reply = Result<Value, Refusal>;

const MAX_FRAME_BYTES: usize = 1_310_720;

fn diagnostic_token(value: &str) -> String {
    value
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn refusal_context(body: &[u8]) -> Value {
    if body.len() > MAX_FRAME_BYTES {
        return Value::Null;
    }
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

fn refusal_outcome(stamp: &Stamp, body: &[u8], error: Refusal) -> HandlerOutcome {
    let request = refusal_context(body);
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let params = &request["params"];
    let kind = (method == "consent.request")
        .then(|| params.get("kind").and_then(Value::as_str))
        .flatten();
    let request_ids: Vec<String> = if kind == Some("secret_use") {
        params["secret_use"]["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("request_id").and_then(Value::as_str))
            .take(16)
            .map(diagnostic_token)
            .collect()
    } else {
        Vec::new()
    };
    let elicitation_id = if matches!(
        method,
        "consent.get"
            | "consent.answer"
            | "consent.await"
            | "consent.withdraw"
            | "consent.detach"
            | "consent.report_execution"
    ) {
        params
            .get("elicitation_id")
            .or_else(|| params.get("elicitationId"))
            .and_then(Value::as_str)
    } else {
        None
    };
    let scope_kind = stamp
        .scope
        .as_ref()
        .map(|scope| serde_json::to_value(scope.kind).expect("scope kind serialization"));
    // Caller identifiers are bounded tokens, not free-form text. Never log
    // refusal messages, statements, answers, option text or stored card bodies.
    tracing::info!(
        method = ?diagnostic_token(method),
        code = error.code,
        reason = ?error.reason,
        // The last one is the reason; one before it only says what that means.
        cause = (error.causes.as_ref())
            .and_then(|causes| causes.last())
            .map(|cause| cause.code.as_str()),
        principal = ?diagnostic_token(stamp.label()),
        kind = ?kind.map(diagnostic_token),
        scope_kind = ?scope_kind.as_ref().and_then(|kind| kind.as_str()),
        scope_ref = ?stamp.scope.as_ref().map(|scope| diagnostic_token(&scope.scope_ref)),
        scope_epoch = ?stamp.scope.as_ref().map(|scope| scope.scope_epoch),
        request_id = ?request_ids,
        elicitation_id = ?elicitation_id.map(diagnostic_token),
        "request refused"
    );
    match error.causes {
        Some(causes) => HandlerOutcome::ErrorWithDetail {
            code: error.code.into(),
            message: error.message,
            detail: causes.add_to_detail(None),
        },
        None if error.reason == Some("words_incomplete") => HandlerOutcome::ErrorWithDetail {
            code: error.code.into(),
            message: error.message,
            detail: json!({"reason": "words_incomplete"}),
        },
        None => HandlerOutcome::Error {
            code: error.code.into(),
            message: error.message,
        },
    }
}

async fn confirm_on_route(ctx: Option<&RequestCtx>, summary: &str) -> bool {
    match ctx {
        // Plain confirmation on the answering route cannot use the shortcut
        // that allows some named operations without a prompt.
        Some(ctx) => ctx
            .module_handle()
            .confirm_operator(&operator_summary::line(summary), &ctx.route_handle())
            .await
            .is_ok(),
        None => false,
    }
}

async fn confirm_operation_on_route(
    ctx: Option<&RequestCtx>,
    summary: &str,
    operation: &str,
) -> bool {
    match ctx {
        Some(ctx) => ctx
            .module_handle()
            .confirm_operation(
                &operator_summary::line(summary),
                &ctx.route_handle(),
                operation,
            )
            .await
            .is_ok(),
        None => false,
    }
}

/// Ask on the answering route with the card's or the option's own text.
async fn confirm_card_text(ctx: Option<&RequestCtx>, text: &str) -> bool {
    let summary = operator_summary::line(text);
    confirm_on_route(
        ctx,
        if summary.is_empty() {
            "Approve the request shown in Alfonso"
        } else {
            &summary
        },
    )
    .await
}

async fn confirm_sandbox_escape(ctx: Option<&RequestCtx>, always: bool) -> bool {
    confirm_on_route(
        ctx,
        if always {
            "Always allow the programs shown in Alfonso for this project, outside the sandbox"
        } else {
            "Run the command shown in Alfonso once, outside the sandbox"
        },
    )
    .await
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new("elicitation_invalid_request", message).reason("request_shape")
}

fn option_group_declared(params: &Value) -> Result<bool, Refusal> {
    checked_feature_declared(params, "option-group")
}

fn checked_feature_declared(params: &Value, feature: &str) -> Result<bool, Refusal> {
    let Some(features) = params.get("clientFeatures") else {
        return Ok(false);
    };
    let features = features
        .as_array()
        .filter(|features| features.iter().all(Value::is_string))
        .ok_or_else(|| {
            invalid("clientFeatures must be an array of strings").reason("client_features_invalid")
        })?;
    Ok(features.iter().any(|value| value == feature))
}

fn feature_declared(params: &Value, feature: &str) -> bool {
    params
        .get("clientFeatures")
        .and_then(Value::as_array)
        .is_some_and(|features| features.iter().any(|value| value == feature))
}

/// Whether an app may send this member with an answer to any card. Settings cards
/// alone have rounds, but an app that sends `expectedRound` with every answer has
/// to be able to answer the others, too: they ignore it.
fn answers_every_card(member: &str) -> bool {
    matches!(
        member,
        "elicitationId" | "choiceId" | "clientFeatures" | "expectedRound"
    )
}

fn flow_entry_statements_visible(request: &ConsentRequest, params: &Value) -> bool {
    feature_declared(params, FLOW_ENTRY_STATEMENTS)
        || request
            .retained_flow_install_secrets()
            .is_ok_and(|body| body.is_none_or(|body| !body.requires_entry_statements))
}

fn flow_install_fleet_reader_missing(request: &ConsentRequest, params: &Value) -> bool {
    !feature_declared(params, FLOW_INSTALL_FLEET_STATEMENTS) && has_fleet_flow_statements(request)
}

fn has_fleet_flow_statements(request: &ConsentRequest) -> bool {
    request
        .retained_flow_install_secrets()
        .is_ok_and(|body| body.is_some_and(|body| body.requires_fleet_statements))
}

const GRANT_CARD_ALTERNATIVES: &str = "grant-card-alternatives";
const GRANT_CARD_BATCH: &str = "grant-card-batch";

fn grant_card_variants_visible(params: &Value, alternatives: bool, batch: bool) -> bool {
    (!alternatives || feature_declared(params, GRANT_CARD_ALTERNATIVES))
        && (!batch || feature_declared(params, GRANT_CARD_BATCH))
}

/// An automation install card with grant entries is listed, served and
/// answerable only for a reader that can render and sign its grants. A card
/// that also has statement entries needs `flow-install-entry-statements`
/// too; `requires_entry_statements` already says so for those cards.
fn flow_install_grants_visible(request: &ConsentRequest, params: &Value) -> bool {
    feature_declared(params, FLOW_INSTALL_GRANTS)
        || request
            .retained_flow_install_secrets()
            .is_ok_and(|body| body.is_none_or(|body| body.grants.is_empty()))
}

/// Whether an answer must be refused for the automation install grant reader
/// feature: the card has grant entries and the reader lacks
/// `flow-install-grants`, or lacks `flow-install-entry-statements` that the
/// card's statement entries need beside them.
fn flow_install_grants_reader_missing(request: &ConsentRequest, params: &Value) -> bool {
    !flow_install_grants_visible(request, &Value::Null)
        && !(flow_install_grants_visible(request, params)
            && flow_entry_statements_visible(request, params))
}

/// A card with a temporary preview is listed, served and answerable only for a
/// reader that declares the feature, because an older app can't open the text.
fn transient_preview_visible(request: &ConsentRequest, params: &Value) -> bool {
    request.preview_digest.is_none() || feature_declared(params, transient_preview::FEATURE)
}

const SANDBOX_ESCAPE_ALWAYS: &str = "sandbox-escape-always";
const SANDBOX_ESCAPE_ALWAYS_LABEL: &str = "sandbox-escape-always-label";

/// Capability and app feature for a choice that asks for "Verify it's you" by itself.
const OPTION_PRESENCE_CAPABILITY: &str = "option-presence/v1";
const OPTION_PRESENCE: &str = "option-presence";

/// Capability and app feature for serving the computer's clock beside cards.
const SERVED_TIME_CAPABILITY: &str = "served-time/v1";
const SERVED_TIME_FEATURE: &str = "served-time";

const GRANT_HOUR: &str = "grant-hour";

/// The optional parts of a card that the reading app declared it can show.
/// `surface_options` leaves the others out of every operator projection.
#[derive(Clone, Copy)]
struct Shown {
    option_group: bool,
    sandbox_escape_always: bool,
    sandbox_escape_always_label: bool,
    option_presence: bool,
    option_grants: bool,
    config_plan_files: bool,
    /// The reader is a paired phone or the app on a paired computer.
    paired: bool,
}

impl Shown {
    fn new(stamp: &Stamp, params: &Value, option_group: bool) -> Self {
        Self {
            option_group,
            sandbox_escape_always: feature_declared(params, SANDBOX_ESCAPE_ALWAYS),
            sandbox_escape_always_label: feature_declared(params, SANDBOX_ESCAPE_ALWAYS_LABEL),
            option_presence: feature_declared(params, OPTION_PRESENCE),
            option_grants: feature_declared(params, option_grants::FEATURE),
            config_plan_files: feature_declared(params, CONFIG_PLAN_FILES),
            paired: stamp.paired_answering_device().is_some(),
        }
    }
}

fn surface_options(mut value: Value, shown: Shown, record: &ElicitationRecord) -> Value {
    // Older versions leave the member out, also when a paired computer is asked for
    // every command whatever the card says. An app that finds `false` here knows that
    // a tap is enough.
    if shown.paired && value["kind"] == "sandbox_escape" && value.get("requirePresence").is_none() {
        value["requirePresence"] = json!(false);
    }
    let hide_always = !shown.sandbox_escape_always && value["kind"] == "sandbox_escape";
    if hide_always {
        if let Some(body) = value
            .get_mut("sandboxEscape")
            .and_then(Value::as_object_mut)
        {
            body.remove("always_programs");
        }
        value
            .as_object_mut()
            .expect("card object")
            .remove("includeWorktrees");
    }
    if !shown.config_plan_files {
        if let Some(plan) = value.get_mut("configPlan").and_then(Value::as_object_mut) {
            hide_config_plan_files(plan);
        }
    }
    // A settled card offers nothing any more. The app has to be able to say what
    // was chosen, on this device or on another one.
    let hide_always = hide_always && value["answeredChoiceId"] != "always_programs";
    if let Some(options) = value.get_mut("options").and_then(Value::as_array_mut) {
        options.retain(|option| {
            (shown.option_group || option["group"] != "danger")
                && (!hide_always || option["id"] != "always_programs")
                && (shown.option_presence || option.get("require_presence").is_none())
        });
    }
    record.project_phone_words(&mut value, shown.option_grants);
    if shown.sandbox_escape_always_label && value["kind"] == "sandbox_escape" {
        SandboxEscape::use_clear_label(&mut value);
    }
    value
}
/// Replace the members this app can't show with their names under
/// `other_sections`. Apps already offer only Decline when that object is not
/// empty, so an app that predates the members can't approve what it hides.
fn hide_config_plan_files(plan: &mut Map<String, Value>) {
    let hidden: Vec<&str> = cingulate_decode::CONFIG_PLAN_FILES_MEMBERS
        .into_iter()
        .filter(|member| plan.remove(*member).is_some())
        .collect();
    if !hidden.is_empty() {
        plan.entry("other_sections").or_insert_with(|| json!({}))["not_shown"] = json!(hidden);
    }
}

/// The code of a refusal that comes from the store itself.
const STORE_ERROR: &str = "elicitation_store_error";

fn store_error(error: cingulate_store::Error) -> Refusal {
    let refusal = Refusal::new(error.code(), error.to_string());
    match error {
        // The folder field path is a JSON message, not a Display string with a code prefix.
        cingulate_store::Error::Refused(error) if error.reason == Some("folder_choice_invalid") => {
            error
        }
        cingulate_store::Error::Refused(error) => Refusal {
            reason: error.reason,
            causes: error.causes,
            ..refusal
        },
        error => refusal.with_causes(causes::store(error.cause(MODULE_ID))),
    }
}
fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, Refusal> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("{key} must be a string")).reason("param_type"))
}
/// The `reason` of `consent.withdraw`. The store knows which ones a card takes.
fn withdrawal_reason(params: &Value) -> Result<Option<&str>, Refusal> {
    params
        .get("reason")
        .map(|_| text(params, "reason"))
        .transpose()
}
fn integer(params: &Value, key: &str) -> Result<i64, Refusal> {
    params
        .get(key)
        .and_then(Value::as_i64)
        .filter(|v| *v >= 0)
        .ok_or_else(|| invalid(format!("{key} must be a nonnegative integer")).reason("param_type"))
}
fn operator(stamp: &Stamp) -> Result<(), Refusal> {
    federated::facts(stamp)?;
    if stamp.operator_surface {
        Ok(())
    } else {
        Err(Refusal::new(
            "elicitation_operator_required",
            "operator surface required",
        ))
    }
}

impl Handler {
    pub fn new(options: Options) -> Self {
        Self {
            inner: Arc::new(Inner {
                access_runtime: StdMutex::new(Arc::new(access::UnavailableAccessRuntime)),
                permissions_runtime: StdMutex::new(Arc::new(
                    permissions::UnavailablePermissionsRuntime,
                )),
                grant_revokes: grant_revoke::State::default(),
                email_scope_warnings: permissions_email_scope::Warnings::default(),
                linked_row_warnings: permissions_linked_rows::Warnings::default(),
                module_warnings: permissions_fleet::ModuleWarnings::default(),
                permissions_list_warnings: permissions_list_warnings::Warnings::default(),
                denial_records: permissions::DenialRecordCache::default(),
                fleet_status_read_at_ms: StdMutex::new(None),
                fleet_records: fleet_records::State::default(),
                notice_delivery: access::NoticeDelivery::default(),
                execution_maintenance: Mutex::new(execution::Maintenance::default()),
                access_maintenance: Mutex::new(access::Maintenance::default()),
                options,
                store: Mutex::new(None),
                store_health: StdMutex::default(),
                machine_id: StdMutex::new(None),
                waiters: StdMutex::new(Waiters::default()),
                routes: StdMutex::new(HashMap::new()),
                timer: StdMutex::new(None),
                retry: StdMutex::new(None),
                bus_task: StdMutex::new(None),
                bus_metrics: card_settled::Metrics::default(),
                writes: AtomicU64::new(0),
                history_generation: AtomicU64::new(0),
                changes: watch::channel(()).0,
                late_names: StdMutex::default(),
                names_found: watch::channel(()).0,
                stopping: watch::channel(false).0,
                unfinished_calls: watch::channel(0).0,
                watch_slots: pending_watch::watch_slots(),
                presence: StdMutex::new(BTreeMap::new()),
                presence_changes: watch::channel(()).0,
                previews: StdMutex::new(transient_preview::Previews::default()),
                unlisted: pending_list::Unlisted::default(),
                settings: StdMutex::default(),
                named_features: StdMutex::default(),
                went_back: went_back::State::default(),
            }),
        }
    }

    /// Replace the challenge generator, so recorded samples can show fixed
    /// challenges. Built only for tests and sample generators.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn set_preview_challenge_source(&self, source: ChallengeSource) {
        self.previews().set_source(source);
    }

    fn previews(&self) -> std::sync::MutexGuard<'_, transient_preview::Previews> {
        self.inner.previews.lock().expect("preview lock")
    }

    fn store_health(&self) -> std::sync::MutexGuard<'_, store_health::StoreHealth> {
        self.inner.store_health.lock().expect("store health lock")
    }

    pub fn health_report(&self) -> HealthReport {
        self.measured_health().0
    }

    /// The report, and for an app every reason that holds, the worst one first.
    fn measured_health(&self) -> (HealthReport, Option<Causes>) {
        let (store, mut reasons) = {
            let health = self.store_health();
            (health.report(), health.causes())
        };
        let mut report = HealthReport {
            metrics: Some(self.inner.bus_metrics.json()),
            ..store
        };
        reasons.extend(self.settings().annotate(&mut report));
        (report, Causes::new(reasons).ok())
    }

    pub async fn hello_ack(&self, ack: &ModuleHelloAckBody) {
        *self.inner.machine_id.lock().expect("machine lock") = ack.machine_id.clone();
        let descriptor = match ack
            .storage
            .as_ref()
            .map(|v| serde_json::from_value::<StorageDescriptor>(v.clone()))
            .transpose()
        {
            Ok(descriptor) => {
                storage_descriptor(descriptor.as_ref(), &self.inner.options.data_home)
            }
            Err(error) => {
                tracing::error!(%error, "invalid storage descriptor");
                return;
            }
        };
        // Write the backup catalog before the store opens, so a first start on
        // a fresh machine has it even if the store is briefly held elsewhere.
        engram::bootstrap_catalog(&descriptor);
        if let Some(retry) = self.inner.retry.lock().expect("retry lock").take() {
            retry.abort();
        }
        let mut retry = store_health::Retry::new();
        let Err(error) = self.try_open(&descriptor).await else {
            return;
        };
        if !self.open_failed(&error, retry.in_handover()) {
            return;
        }
        // A full disk, a folder that isn't mounted yet or another process that
        // still holds the store: all of them can pass without a restart.
        let weak = Arc::downgrade(&self.inner);
        let clock = self.inner.options.clock.clone();
        let task = tokio::spawn(async move {
            loop {
                let wait = retry.wait_ms();
                clock.sleep_until(clock.now_ms().saturating_add(wait)).await;
                let Some(inner) = weak.upgrade() else { return };
                let handler = Handler { inner };
                if *handler.inner.stopping.borrow() {
                    return;
                }
                match handler.try_open(&descriptor).await {
                    Ok(()) => {
                        // Its folder may not have been there the first time.
                        engram::bootstrap_catalog(&descriptor);
                        tracing::info!("consent store opened after earlier failures");
                        return;
                    }
                    Err(error) => {
                        if !handler.open_failed(&error, retry.in_handover()) {
                            return;
                        }
                    }
                }
            }
        });
        *self.inner.retry.lock().expect("retry lock") = Some(task.abort_handle());
    }

    /// Note why the store didn't open. Returns whether to try again.
    fn open_failed(&self, error: &cingulate_store::Error, in_handover: bool) -> bool {
        let trouble = error.trouble();
        let handover = in_handover && error.is_lease_held();
        let news = self.store_health().open_failed(error, handover);
        let retry = trouble.may_pass();
        // Once per reason, not once per try.
        if news && !handover {
            tracing::error!(%error, retry, "consent store open failed");
        }
        retry
    }

    async fn try_open(&self, descriptor: &StorageDescriptor) -> Result<(), cingulate_store::Error> {
        let now = self.inner.options.clock.now_ms();
        let (mut store, mut settlements) = match &self.inner.options.number_floor {
            Some(floor) => ConsentStore::open_with_number_floor(descriptor, now, floor.clone())?,
            None => ConsentStore::open(descriptor, now)?,
        };
        if let Some(clock) = &self.inner.options.uptime_clock {
            store.set_uptime_clock(clock.clone());
        }
        if let Some(source) = &self.inner.options.revoke_id_source {
            store.set_revoke_id_source(source.clone());
        }
        store.set_change_log_rows(self.inner.options.change_log_rows);
        store.set_everyday_check(self.everyday_check())?;
        // Preview text lives only in memory, so a card filed before this
        // process started can never show it again: withdraw such cards.
        let unavailable = {
            let previews = self.previews();
            store.withdraw_unavailable_previews(
                |id| previews.holds(id),
                self.inner.options.clock.now_ms(),
            )?
        };
        settlements.extend(unavailable);
        self.settlements(&settlements).await;
        self.went_back_on_open(&store).await;
        {
            // The setting may have changed since the store was opened.
            let mut open = self.inner.store.lock().await;
            store.set_everyday_check(self.everyday_check())?;
            self.note_writes(&store);
            self.inner.bus_metrics.refresh(&store);
            *open = Some(store);
        }
        self.store_health().opened();
        self.inner.fleet_records.wake();
        self.spawn_pending_notices().await;
        if self.inner.options.sweep_timer {
            self.start_timer();
        }
        Ok(())
    }

    fn start_timer(&self) {
        self.stop_timer();
        let weak = Arc::downgrade(&self.inner);
        let clock = self.inner.options.clock.clone();
        let task = tokio::spawn(async move {
            let mut failing = false;
            loop {
                clock.sleep_until(clock.now_ms().saturating_add(1000)).await;
                let Some(inner) = weak.upgrade() else { return };
                // One line per outage: on a full disk, a line per second makes
                // it worse.
                match (Handler { inner }).timer_tick().await {
                    Err(error) if !failing => {
                        tracing::error!(%error, "consent sweep failed; will retry every second");
                        failing = true;
                    }
                    Ok(()) if failing => {
                        tracing::info!("consent sweep works again");
                        failing = false;
                    }
                    _ => {}
                }
            }
        });
        *self.inner.timer.lock().expect("timer lock") = Some(task.abort_handle());
    }

    pub fn stop_timer(&self) {
        if let Some(timer) = self.inner.timer.lock().expect("timer lock").take() {
            timer.abort();
        }
    }

    /// The timer and deterministic tests use exactly the same sweep path.
    pub async fn timer_tick(&self) -> Result<(), Refusal> {
        self.available()?;
        let result = self.tick().await;
        let mut health = self.store_health();
        match &result {
            Ok(()) => health.tick_passed(),
            Err(error) if error.code == STORE_ERROR => health.tick_failed(),
            Err(_) => {}
        }
        drop(health);
        result
    }

    async fn tick(&self) -> Result<(), Refusal> {
        let check = self.store_health().take_check();
        let settlements = self
            .with_store(|store| {
                if check {
                    store.check_writable()?;
                }
                store.sweep(self.inner.options.clock.now_ms())
            })
            .await?;
        self.settlements(&settlements).await;
        self.purge_previews().await?;
        self.execution_maintenance().await?;
        self.access_maintenance().await?;
        self.look_for_late_names().await;
        self.went_back_on_tick().await;
        Ok(())
    }

    /// Drop any held preview whose card is no longer pending. Settlement paths
    /// drop previews as they commit; this sweep is a backstop for any path
    /// that settled a card without reporting it.
    async fn purge_previews(&self) -> Result<(), Refusal> {
        let ids = self.previews().ids();
        if ids.is_empty() {
            return Ok(());
        }
        let now = self.inner.options.clock.now_ms();
        let guard = self.inner.store.lock().await;
        let store = guard
            .as_ref()
            .ok_or_else(|| self.store_not_open("consent_unavailable"))?;
        for id in ids {
            let pending = store
                .get_phone(&id, now)
                .map_err(store_error)?
                .is_some_and(|record| record.state == State::Pending);
            if !pending {
                self.previews().forget(&id);
            }
        }
        Ok(())
    }

    fn available(&self) -> Result<(), Refusal> {
        let health = self.store_health();
        if health.is_open() {
            Ok(())
        } else {
            Err(Self::closed_store("consent_unavailable", &health))
        }
    }

    fn closed_store(code: &'static str, health: &store_health::StoreHealth) -> Refusal {
        Refusal::new(code, "consent store is not open").with_causes(causes::store(health.cause()))
    }

    fn store_not_open(&self, code: &'static str) -> Refusal {
        Self::closed_store(code, &self.store_health())
    }

    async fn with_store<T>(
        &self,
        f: impl FnOnce(&ConsentStore) -> Result<T, cingulate_store::Error>,
    ) -> Result<T, Refusal> {
        let guard = self.inner.store.lock().await;
        let store = guard
            .as_ref()
            .ok_or_else(|| self.store_not_open("consent_unavailable"))?;
        let result = f(store);
        self.note_writes(store);
        result.map_err(|error| {
            if error.code() == STORE_ERROR {
                self.store_health().failed_with(&error);
            }
            store_error(error)
        })
    }

    #[cfg(feature = "test-seams")]
    pub async fn limit_database_pages(&self) -> Result<(), Refusal> {
        self.with_store(ConsentStore::limit_database_pages).await
    }

    /// Inspect the current card under the store lock. Even a refused read can
    /// expire other cards, so deliver those settlements after dropping the lock.
    async fn with_visible_card(
        &self,
        stamp: &Stamp,
        params: &Value,
        id: &str,
        read: impl FnOnce(ElicitationRecord) -> Reply,
    ) -> Reply {
        let now = self.inner.options.clock.now_ms();
        let (events, result) = self
            .with_store(|store| {
                let events = store.sweep(now)?;
                self.previews().forget_settled(&events);
                let result = match store.get_phone(id, now) {
                    Ok(Some(card)) if stamp.card_visible(&card, params) => read(card),
                    Ok(_) => Err(Refusal::new(
                        "elicitation_not_found",
                        "elicitation not found",
                    )),
                    Err(error) => Err(store_error(error)),
                };
                Ok((events, result))
            })
            .await?;
        self.settlements(&events).await;
        result
    }

    fn block_until(&self, id: &str) -> Option<i64> {
        self.inner
            .waiters
            .lock()
            .expect("waiter lock")
            .cards
            .get(id)
            .and_then(|waiters| waiters.values().map(|w| w.deadline).max())
    }
    fn project(&self, record: &ElicitationRecord, phone: bool) -> Value {
        let block = self.block_until(&record.elicitation_id);
        if phone {
            self.project_phone(record, block, false)
        } else {
            record.requester_wire(block)
        }
    }
    fn project_phone(
        &self,
        record: &ElicitationRecord,
        block: Option<i64>,
        preview_once: bool,
    ) -> Value {
        let mut value = record.phone(block);
        // Apps get the names in the rendered card, never the guard's own list.
        if let Some(grant) = value.get_mut("grant").and_then(Value::as_object_mut) {
            grant.remove("subject_names");
        }
        if let Some(name) = card_requester_name(&record.requester, &record.request.kind) {
            value["requesterName"] = json!(name);
        }
        self.previews().mark(record, &mut value, preview_once);
        value
    }
    fn card_answer_refused(
        &self,
        record: &ElicitationRecord,
        refusal: cingulate_store::CardAnswerRefusal,
        grant_names: &cingulate_grant::Names,
        secret_use_names: &secret_use::VaultComputers,
        shown: Shown,
    ) -> Result<Value, Refusal> {
        // The app draws the card again from this reply, so it has to be the card
        // that every other read returns.
        let card = grant_card::project(self.project(record, true), record, grant_names, shown)?;
        let card = secret_use::project(card, record, secret_use_names);
        let mut reply = json!({
            "ok": false,
            "code": refusal.code(),
            "elicitation": surface_options(card, shown, record),
        });
        if let cingulate_store::CardAnswerRefusal::PickInvalid { section } = refusal {
            reply["message"] = json!({"section": section});
        }
        Ok(reply)
    }
    fn wake(&self, id: &str) {
        if let Some(waiters) = self
            .inner
            .waiters
            .lock()
            .expect("waiter lock")
            .cards
            .get(id)
        {
            for waiter in waiters.values() {
                waiter.wake.send_replace(());
            }
        }
    }
    async fn settlements(&self, settlements: &[ElicitationRecord]) {
        self.previews().forget_settled(settlements);
        for record in settlements {
            self.wake(&record.elicitation_id);
        }
        // Settlement notices share the durable outbox with late answers. Send
        // them off the request path; the maintenance tick retries failures.
        if !settlements.is_empty() {
            self.spawn_pending_notices().await;
        }
    }

    async fn spawn_pending_notices(&self) {
        let now = self.inner.options.clock.now_ms();
        if self.inner.notice_delivery.waits(now) {
            return;
        }
        let due = {
            let store = self.inner.store.lock().await;
            let Some(store) = store.as_ref() else {
                return;
            };
            store.access_notice_due(now)
        };
        // An empty delivery task would keep the handler and its store lease
        // alive after shutdown, despite having no durable work to finish.
        match due {
            Ok(true) => self.spawn_notice_delivery(),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%error, "notice outbox read failed; maintenance will retry")
            }
        }
    }

    /// In-process envelope entry point, without a daemon route for confirmation.
    pub async fn handle_stamped(&self, stamp: &Stamp, body: &[u8]) -> HandlerOutcome {
        self.handle_envelope(stamp, body, None).await
    }

    async fn handle_envelope(
        &self,
        stamp: &Stamp,
        body: &[u8],
        ctx: Option<&RequestCtx>,
    ) -> HandlerOutcome {
        if body.len() > MAX_FRAME_BYTES {
            return refusal_outcome(
                stamp,
                body,
                Refusal::new(
                    "elicitation_request_too_large",
                    "consent envelope exceeds 1310720 bytes",
                ),
            );
        }
        #[derive(Deserialize)]
        struct WireRequest {
            method: String,
            #[serde(default)]
            params: Value,
        }
        let reply = match serde_json::from_slice::<WireRequest>(body) {
            // Keep the large dispatch state out of the futures that await this handler.
            Ok(request) => {
                Box::pin(self.dispatch_with_context(
                    stamp,
                    &request.method,
                    request.params,
                    ctx,
                    confirm_on_route(ctx, "Approve the request shown in Alfonso"),
                ))
                .await
            }
            Err(_) => Err(
                Refusal::new("invalid_request", "request envelope fields are invalid")
                    .reason("envelope_invalid"),
            ),
        };
        match reply {
            Ok(reply) => HandlerOutcome::Response(
                serde_json::to_vec(&json!({"result":reply})).expect("wire serialization"),
            ),
            Err(error) => refusal_outcome(stamp, body, error),
        }
    }

    async fn dispatch(&self, stamp: &Stamp, method: &str, params: Value) -> Reply {
        Box::pin(self.dispatch_with_context(stamp, method, params, None, ready(false))).await
    }

    async fn dispatch_with_context(
        &self,
        stamp: &Stamp,
        method: &str,
        params: Value,
        ctx: Option<&RequestCtx>,
        confirm_card: impl Future<Output = bool> + Send,
    ) -> Reply {
        // Both kinds of cards leave the inner dispatch at different places, so
        // the computer's time is added here. Lists add it themselves, because it
        // counts toward the page size. A malformed `clientFeatures` counts as not
        // declared; the inner dispatch decides whether to refuse it.
        let served_time = stamp.operator_surface
            && matches!(method, "consent.get" | "consent.answer")
            && checked_feature_declared(&params, SERVED_TIME_FEATURE).unwrap_or(false);
        let app = (method == "consent.list_pending")
            .then(|| app_features::named(stamp, &params))
            .flatten();
        // An answer can commit and then wait for display names. If the person
        // deletes the history meanwhile, the names in it must not come back.
        let answering = (method == "consent.answer")
            .then(|| self.inner.history_generation.load(Ordering::Relaxed));
        let mut reply = self
            .dispatch_with_context_inner(stamp, method, params, ctx, confirm_card)
            .await
            .inspect_err(|error| {
                if error.code == STORE_ERROR {
                    self.store_health().suspect();
                }
            })?;
        if let Some(generation) = answering {
            if reply["ok"] == true && reply["alreadyAnswered"] == false {
                self.keep_names_of_answer(stamp.answering_device(), generation);
            }
        }
        if served_time {
            self.add_served_time(method, &mut reply);
        }
        if let Some(app) = app {
            self.remember_app(app);
        }
        Ok(reply)
    }

    /// Put the time at which this reply was built on its card. A watch item gets
    /// it too, because it is made from a `consent.get`.
    fn add_served_time(&self, method: &str, reply: &mut Value) {
        let card = if method == "consent.get" {
            Some(reply)
        } else {
            // An answer to an unknown card has none.
            reply.get_mut("elicitation")
        };
        if let Some(card) = card.and_then(Value::as_object_mut) {
            card.insert(
                "servedAtMs".into(),
                json!(self.inner.options.clock.now_ms()),
            );
        }
    }

    async fn dispatch_with_context_inner(
        &self,
        stamp: &Stamp,
        method: &str,
        params: Value,
        ctx: Option<&RequestCtx>,
        confirm_card: impl Future<Output = bool> + Send,
    ) -> Reply {
        federated::facts(stamp)?;
        if method == "health.check" {
            return Ok(serde_json::to_value(self.health_report()).expect("health serialization"));
        }
        if !OPERATIONS.iter().any(|(name, _)| *name == method) {
            return Err(Refusal::new(
                "unknown_method",
                format!("unknown method {method}"),
            ));
        }
        if let Some(reply) = self.presence_dispatch(stamp, method, &params) {
            return reply;
        }
        if method == settings::QUERY {
            settings::admit_query(stamp)?;
            return Ok(json!({"card_check": self.settings().card_check()}));
        }
        if method == app_features::QUERY {
            settings::admit_query(stamp)?;
            self.available()?;
            return self.app_features(&params).await;
        }
        if method == restore_here::QUERY {
            return self.restore_here(stamp, &params).await;
        }
        if method == waiting_cards::QUERY {
            return self.waiting_cards(stamp, &params).await;
        }
        if method == fleet_records::SETTING_PUBLISH {
            return self.fleet_setting_publish(stamp, &params).await;
        }
        if method == fleet_records::RECORD_PUBLISH {
            return self.fleet_record_publish(stamp, &params).await;
        }
        if matches!(
            method,
            permissions_reports::REMOVED | permissions_reports::GIVEN
        ) {
            return self.report_permission(method, stamp, &params).await;
        }
        if method == "consent.request"
            && params.get("inputs").is_some()
            && params.get("kind").and_then(Value::as_str) != Some("consent")
        {
            return Err(Refusal::new(
                "elicitation_invalid_request",
                "inputs require consent kind",
            ));
        }
        if let Some(reply) = self.permissions_dispatch(stamp, method, &params, ctx).await {
            return reply;
        }
        self.available()?;
        if method == transient_preview::OPEN {
            return self.preview_open(stamp, &params).await;
        }
        if method == option_grants::PICKED {
            return self.picked_grants(stamp, &params).await;
        }
        if method == history::HISTORY {
            // The same readers as for consent.list_pending.
            operator(stamp)?;
            return self.history(stamp, &params).await;
        }
        if method == history::DELETE {
            operator(stamp)?;
            return self.delete_history(stamp, &params, ctx).await;
        }
        // A direct caller can still read its own card with the requester form
        // (`elicitation_id`); the operator form (`elicitationId`) needs trust.
        if method == "consent.get"
            && stamp.label() == "direct"
            && !stamp.operator_surface
            && params.get("elicitationId").is_some()
        {
            operator(stamp)?;
        }
        let mut confirm_card = std::pin::pin!(confirm_card);
        if let Some(reply) = self
            .access_dispatch(stamp, method, &params, confirm_card.as_mut())
            .await
        {
            return reply;
        }
        let operator_surface = stamp.operator_surface;
        if stamp.label() == "reserved:callosum"
            && method == "consent.get"
            && !operator_surface
            && params.get("elicitationId").is_some()
        {
            return Err(stamp.refuse());
        }
        if (method == "consent.report_unverified" && stamp.label() != "reserved:callosum")
            || (stamp.label() == "reserved:callosum"
                && !matches!(
                    method,
                    "consent.request"
                        | "consent.get"
                        | "consent.await"
                        | "consent.withdraw"
                        | "consent.release_inputs"
                        | "consent.report_unverified"
                        | "consent.answer"
                        | "consent.list_pending"
                        | "consent.watch_pending"
                ))
        {
            return Err(stamp.refuse());
        }
        match method {
            "consent.answer" | "consent.list_pending" | "consent.watch_pending" => operator(stamp)?,
            "consent.get" if operator_surface => {}
            "consent.outcomes" => {
                if stamp.label() != PREFRONTAL_PRINCIPAL || federated::facts(stamp)?.is_some() {
                    return Err(stamp.refuse());
                }
            }
            _ => stamp.authorize_owner()?,
        }
        if method == WATCH_PENDING {
            // The watch streams, so it is served by handle_watch_stamped. A
            // unary call reaching here is refused only after the same
            // admission as consent.list_pending.
            return Err(
                invalid("consent.watch_pending is a watch; subscribe to it as a stream")
                    .reason("watch_unary"),
            );
        }
        let option_group = if matches!(method, "consent.answer" | "consent.list_pending")
            || (method == "consent.get" && operator_surface)
        {
            option_group_declared(&params)?
        } else {
            false
        };
        if method == "consent.request" {
            if let Some(field) = ["scopes", "suggested_is"]
                .into_iter()
                .find(|field| params.get(field).is_some())
            {
                return Err(cingulate_decode::folder_choice::invalid_field(field));
            }
            if params.get("kind").and_then(Value::as_str) == Some(recovery_transfer::KIND)
                && !recovery_transfer::filer(stamp)
            {
                return Err(stamp.refuse());
            }
            if params.get("kind").and_then(Value::as_str) == Some("grant")
                && (!stamp.admits_kind("grant") || federated::facts(stamp)?.is_some())
            {
                return Err(stamp.refuse());
            }
            if (params.get("kind").and_then(Value::as_str) == Some("config_plan")
                && (!stamp.admits_kind("config_plan") || federated::facts(stamp)?.is_some()))
                || (stamp.label() == "reserved:callosum"
                    && !matches!(
                        params.get("kind").and_then(Value::as_str),
                        Some("config_plan" | "consent")
                    ))
            {
                return Err(stamp.refuse());
            }
            // The issuing vault files fleet `secret_use` cards from its own
            // route, which carries no agent scope; every other filer needs one.
            if params.get("kind").and_then(Value::as_str) == Some("secret_use")
                && (!stamp.admits_kind("secret_use")
                    || (stamp.scope.is_none() && stamp.label() != VAULT))
            {
                return Err(stamp.refuse());
            }
            if params.get("kind").and_then(Value::as_str) == Some("vault_access")
                && (!stamp.admits_kind("vault_access") || federated::facts(stamp)?.is_some())
            {
                return Err(stamp.refuse());
            }
            if params.get("kind").and_then(Value::as_str) == Some("vault_recovery_passkey")
                && (!stamp.admits_kind("vault_recovery_passkey")
                    || federated::facts(stamp)?.is_some())
            {
                return Err(stamp.refuse());
            }
            if params.get("kind").and_then(Value::as_str) == Some("sandbox_escape")
                && (!stamp.admits_kind("sandbox_escape") || stamp.scope.is_none())
            {
                return Err(stamp.refuse());
            }
            let kind = params.get("kind").and_then(Value::as_str);
            if needs_checked_allows(stamp, kind.unwrap_or_default())
                && (sign_in::off_own_route(stamp) || stamp.harness.starts_with("fed-"))
            {
                return Err(Refusal::new(
                    "elicitation_requester_refused",
                    format!(
                        "requester {} must file this consent card from the module's own route, without an agent's scope or carried agent",
                        stamp.label()
                    ),
                ));
            }
            sign_in::admit(stamp, &params)?;
            let (mut request, transient) = ConsentRequest::decode_filing(params)?;
            if needs_checked_allows(stamp, &request.kind) && !allows_are_checked(&request) {
                return Err(invalid(
                    "every allowing option requires require_presence on the card or on each allowing option",
                ));
            }
            // Only the issuing vault may key a `secret_use` card for resends;
            // AFT and Cerebellum keep their closed body.
            if request.secret_use.is_some() && request.dedup_key.is_some() && stamp.label() != VAULT
            {
                return Err(cingulate_decode::secret_use_closed_body_refusal());
            }
            if let Some(grant) = &request.grant {
                for (index, payload) in grant.payloads()?.iter().enumerate() {
                    if stamp.label().strip_prefix("reserved:") != Some(payload.issuer()) {
                        let detail =
                            "grant payload issuer must match the daemon-stamped filer module id";
                        return Err(if grant.alternatives() || grant.batch() {
                            Refusal::new(
                                "elicitation_invalid_request",
                                format!(
                                    "{}.payload_b64url.issuer: {detail}",
                                    grant.entry_path(index)
                                ),
                            )
                        } else {
                            Refusal::new("elicitation_requester_refused", detail)
                        });
                    }
                }
            }
            option_grants::check_filing(stamp, &request)?;
            if let Some(facts) = federated::facts(stamp)? {
                federated::prepare(facts, &mut request)?;
            }
            if let Some(body) = request.flow_install_secrets()? {
                self.check_flow_grant_computer(&body).await?;
            }
            // A replay must not refresh the deadline or depend on a later agent
            // name lookup. The original card may already have been pruned.
            if let Some(body) = request
                .sandbox_escape
                .as_ref()
                .filter(|_| stamp.quick_session() || stamp.sandbox_escape_agent().is_some())
            {
                if let Some(id) = self
                    .with_store(|store| store.sandbox_escape_id(&stamp.owner(), &body.call_key))
                    .await?
                {
                    return Ok(json!({"elicitation_id": id}));
                }
            }
            let mut identity = self.identity(stamp, &request).await?;
            if request.sandbox_escape.is_some() && identity.subject.via_worker {
                if let Some(scope) = &stamp.scope {
                    identity.subject.worker_title = self.worker_title(&scope.scope_ref).await;
                }
            }
            let (id, result) = self
                .with_store(|store| {
                    if let Some(body) = &request.sandbox_escape {
                        if let Some(id) =
                            store.sandbox_escape_id(&identity.owner, &body.call_key)?
                        {
                            return Ok((id, None));
                        }
                    }
                    let result =
                        store.create(&identity, request, self.inner.options.clock.now_ms())?;
                    // Hold the text before the store lock is released, so no
                    // reader sees the new card without its preview marker.
                    let mut previews = self.previews();
                    previews.forget_settled(&result.settlements);
                    if let (Some(preview), Some(digest), State::Pending) = (
                        transient,
                        result.record.request.preview_digest.as_deref(),
                        result.record.state,
                    ) {
                        previews.hold(&result.record.elicitation_id, digest, preview);
                    }
                    drop(previews);
                    Ok((result.record.elicitation_id.clone(), Some(result)))
                })
                .await?;
            if let Some(result) = result {
                self.settlements(&result.settlements).await;
                self.wake(&id);
                if result.created {
                    self.spawn_pending_notices().await;
                }
            }
            return Ok(json!({"elicitation_id": id}));
        }
        let found_by_key;
        let id = match method {
            "consent.get" if operator_surface => Some(text(&params, "elicitationId")?),
            // The requester stopped between its filing and the reply, so it knows
            // the key it filed under and not the id.
            "consent.get" if params.get("dedup_key").is_some() => {
                if params.get("elicitation_id").is_some() {
                    return Err(invalid("elicitation_id and dedup_key exclude each other"));
                }
                let key = text(&params, "dedup_key")?;
                let owner = stamp.owner();
                found_by_key = self
                    .with_store(|store| store.newest_under_key(&owner, key))
                    .await?
                    .ok_or_else(|| {
                        Refusal::new("elicitation_not_found", "no card was filed under this key")
                    })?;
                Some(found_by_key.as_str())
            }
            "consent.answer" => Some(text(&params, "elicitationId")?),
            "consent.get"
            | "consent.await"
            | "consent.withdraw"
            | "consent.detach"
            | "consent.release_inputs"
            | "consent.report_unverified"
            | "consent.report_execution" => Some(text(&params, "elicitation_id")?),
            _ => None,
        };
        if method == "consent.answer" {
            if let Some(reply) = self
                .try_answer_transfer(stamp, id.expect("answer id"), &params)
                .await?
            {
                return Ok(reply);
            }
        }
        let choice = if method == "consent.answer" {
            Some(text(&params, "choiceId")?)
        } else {
            None
        };
        let cursor = match method {
            "consent.answers" | "consent.outcomes" => integer(&params, "since")?,
            "consent.ack" => integer(&params, "cursor")?,
            "consent.await" => integer(&params, "timeout_ms")?.min(120_000),
            _ => 0,
        };
        let session_ended = method == "consent.detach"
            && match params.get("session_ended") {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(invalid("session_ended must be true or omitted")),
            };
        let all_scopes = matches!(method, "consent.answers" | "consent.ack")
            && own_cards::all_scopes(stamp, &params)?;
        let mut card_owner = stamp.owner();
        // A nonexistent owner's id must not expire unrelated cards or leak
        // whether another owner has it, even when supplied params are malformed.
        if matches!(
            method,
            "consent.get"
                | "consent.await"
                | "consent.withdraw"
                | "consent.detach"
                | "consent.release_inputs"
                | "consent.report_unverified"
                | "consent.report_execution"
        ) && !(method == "consent.get" && operator_surface)
        {
            let owner = self
                .with_store(|store| store.owner(id.expect("owner id")))
                .await?;
            if let Some(owner) = owner
                .as_ref()
                .filter(|owner| own_cards::may_act(stamp, method, owner))
            {
                card_owner = owner.clone();
            } else if owner.as_deref() != Some(card_owner.as_str()) {
                if owner.as_deref() == Some(json!(["reserved:callosum", ""]).to_string().as_str()) {
                    return Err(stamp.refuse());
                }
                return Err(Refusal::new(
                    "elicitation_not_owner",
                    "elicitation has no matching owner",
                ));
            }
        }
        if method == "consent.report_unverified" {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Report {
                elicitation_id: String,
                answer_seq: u64,
                code: String,
            }
            let report: Report = serde_json::from_value(params)
                .map_err(|_| invalid("report_unverified fields are invalid"))?;
            let (expired, result) = self
                .with_store(|store| {
                    let now = self.inner.options.clock.now_ms();
                    // A card past its deadline must not stand in for this one.
                    let expired = store.sweep(now)?;
                    let result = store.report_unverified(
                        &stamp.owner(),
                        &report.elicitation_id,
                        report.answer_seq,
                        &report.code,
                        now,
                    );
                    Ok((expired, result))
                })
                .await?;
            self.settlements(&expired).await;
            let record = result.map_err(store_error)?;
            self.wake(&record.elicitation_id);
            self.spawn_pending_notices().await;
            return Ok(self.project(&record, false));
        }
        if method == "consent.await" {
            return self
                .await_card(&stamp.owner(), id.expect("await id"), cursor)
                .await;
        }
        let execution = if method == "consent.report_execution" {
            Some(text(&params, "execution").map_err(|error| {
                if params.get("reason").is_some() {
                    Refusal::new(
                        "elicitation_invalid_execution",
                        "reason requires execution approved_not_executed",
                    )
                } else {
                    error
                }
            })?)
        } else {
            None
        };
        let reason = if method == "consent.report_execution" {
            params
                .get("reason")
                .map(|value| {
                    value.as_str().ok_or_else(|| {
                        Refusal::new(
                            "elicitation_invalid_execution",
                            "reason must be a lowercase snake_case code of 1 to 64 bytes",
                        )
                    })
                })
                .transpose()?
        } else {
            None
        };
        // A mixed list waits once for names, not once for each kind of card.
        // The store is read again below, after the lookups, to serve the current cards.
        let deadline = name_deadline();
        let grants = async {
            let flow_grant_reader = stamp.is_vault_statement_approver()
                && feature_declared(&params, FLOW_INSTALL_GRANTS);
            let option_grant_reader =
                operator_surface && feature_declared(&params, option_grants::FEATURE);
            if stamp.grant_card_visible(&params, false, false)
                || flow_grant_reader
                || option_grant_reader
            {
                self.grant_card_names(
                    method,
                    deadline,
                    id,
                    grant_card::NameReader {
                        grant_cards: stamp.grant_card_visible(&params, false, false),
                        groups: stamp.grant_card_visible(&params, true, false),
                        secrets: stamp.grant_card_visible(&params, false, true),
                        alternatives: feature_declared(&params, GRANT_CARD_ALTERNATIVES),
                        batch: feature_declared(&params, GRANT_CARD_BATCH),
                        flow_install_grants: flow_grant_reader,
                        option_grants: option_grant_reader,
                    },
                    stamp,
                    &params,
                )
                .await
            } else {
                Ok(Default::default())
            }
        };
        let ((grant_names, list_modules), secret_use_names, access_names) = tokio::try_join!(
            grants,
            self.secret_use_names(stamp, method, deadline, id, &params),
            self.pending_access_names(method, deadline),
        )?;
        let guard = self.inner.store.lock().await;
        let store = guard
            .as_ref()
            .ok_or_else(|| self.store_not_open("consent_unavailable"))?;
        let now = self.inner.options.clock.now_ms();
        let secret_use = feature_declared(&params, card_features::SECRET_USE);
        let shown = Shown::new(stamp, &params, option_group);
        let mut sandbox_always = None;
        let mut verified_presence = stamp.verified_phone_presence(&params);
        let paired_app = stamp.paired_app_device().is_some();
        let mut card_answer = cingulate_store::CardPicksAnswer {
            selections: params.get("selections"),
            digest: params.get("picksDigest"),
            include_worktrees: params.get("includeWorktrees"),
            hide_always_programs: !shown.sandbox_escape_always,
            hide_option_presence: !shown.option_presence,
            presence: if verified_presence {
                cingulate_store::PresenceProof::ProductionPhone
            } else {
                cingulate_store::PresenceProof::None
            },
        };
        let mut presence_card = None;
        let mut grant_signature = None;
        let mut extended_grant_answer = None;
        let mut flow_grant_signatures = None;
        let mut option_signatures = None;
        // Whether the signature stands for a check that the answer requires.
        let mut verify_signature = None;
        // Whether a key made it that signs after a tap.
        let mut signed_with_tap = false;
        if method == "consent.answer" || (method == "consent.get" && operator_surface) {
            let id = id.expect("phone id");
            if let Some(record) = recovery_transfer::answer_record(store, id, now, stamp, &params)?
            {
                let admitted = if method == "consent.answer" {
                    stamp.can_answer_card(&record, &params)
                } else {
                    stamp.card_visible(&record, &params)
                };
                if !admitted {
                    let refusal =
                        if method == "consent.answer" && stamp.answer_route_eligible(&record) {
                            causes::missing_client_feature
                        } else {
                            Refusal::new
                        };
                    return Err(refusal(
                        if method == "consent.answer" {
                            if !transient_preview_visible(&record.request, &params) {
                                "elicitation_transient_preview_required"
                            } else if flow_install_fleet_reader_missing(&record.request, &params) {
                                "elicitation_flow_install_fleet_statements_required"
                            } else if flow_install_grants_reader_missing(&record.request, &params) {
                                "elicitation_flow_install_grants_required"
                            } else if record.request.kind == "config_plan" {
                                "elicitation_config_plan_required"
                            } else if record.request.kind == "sandbox_escape" {
                                "elicitation_sandbox_escape_approval_required"
                            } else if record.request.kind == "vault_access" {
                                "elicitation_vault_access_approval_required"
                            } else if record.request.kind == "vault_recovery_passkey" {
                                "elicitation_vault_recovery_passkey_required"
                            } else if record
                                .request
                                .secret_use
                                .as_ref()
                                .is_some_and(|body| body.fleet_member_id().ok().flatten().is_some())
                                && !feature_declared(&params, secret_use::FEATURE)
                            {
                                "elicitation_secret_use_envelope_required"
                            } else if record.request.kind == "grant" {
                                "elicitation_grant_card_required"
                            } else {
                                "elicitation_secret_use_approval_required"
                            }
                        } else {
                            "elicitation_not_found"
                        },
                        if method == "consent.answer"
                            && !transient_preview_visible(&record.request, &params)
                        {
                            "cards with a temporary preview require clientFeatures transient-preview"
                        } else if method == "consent.answer"
                            && flow_install_fleet_reader_missing(&record.request, &params)
                        {
                            "fleet flow install statements require clientFeatures flow-install-fleet-statements"
                        } else if method == "consent.answer"
                            && flow_install_grants_reader_missing(&record.request, &params)
                        {
                            "automation install grants require clientFeatures flow-install-grants, and flow-install-entry-statements when the card also has statement entries"
                        } else if method == "consent.answer"
                            && !flow_entry_statements_visible(&record.request, &params)
                        {
                            "saved-key and connection flow approvals require clientFeatures flow-install-entry-statements"
                        } else if method == "consent.answer" && record.request.kind == "config_plan"
                        {
                            "config_plan requires the verified local Desktop or a paired device with clientFeatures config-plan"
                        } else if method == "consent.answer" && paired_app {
                            "paired desktop must declare the card's approval feature in clientFeatures"
                        } else if method == "consent.answer" {
                            if record.request.kind == "sandbox_escape" {
                                "sandbox escape requires an approving device with clientFeatures sandbox-escape-approval"
                            } else if record.request.kind == "vault_access" {
                                "vault access requires the verified desktop or a production phone with clientFeatures vault-access-approval"
                            } else if record.request.kind == "vault_recovery_passkey" {
                                "vault recovery passkey requires an authorized device with clientFeatures vault-recovery-passkey"
                            } else if record
                                .request
                                .secret_use
                                .as_ref()
                                .is_some_and(|body| body.fleet_member_id().ok().flatten().is_some())
                                && !feature_declared(&params, secret_use::FEATURE)
                            {
                                "fleet secret-use statements require clientFeatures secret-use-envelope"
                            } else if record.request.kind == "grant" {
                                "grant requires an operator with clientFeatures grant-card"
                            } else {
                                "secret use requires a phone with clientFeatures secret-use-approval"
                            }
                        } else {
                            "elicitation not found"
                        },
                    ));
                }
                // Checked before any presence prompt, so nobody is asked to
                // confirm an approval that can't be recorded.
                if choice == Some("approve")
                    && !shown.config_plan_files
                    && record
                        .request
                        .config_plan
                        .as_ref()
                        .is_some_and(cingulate_decode::ConfigPlan::requires_files_feature)
                {
                    return Err(causes::missing_client_feature(
                        "elicitation_invalid_choice",
                        "approving this config_plan requires clientFeatures config-plan-files; without it the card is Decline-only",
                    ));
                }
                // An approval without its signature is refused as incomplete further down.
                if choice == Some("approve")
                    && record.state == State::Pending
                    && params.get("signature_b64url").is_some()
                    && params.get("statement").is_some()
                {
                    let plan = record.request.config_plan.as_ref();
                    if let Some(reason) = plan.and_then(cingulate_decode::ConfigPlan::decline_only)
                    {
                        return Err(Refusal::new("elicitation_invalid_choice", reason));
                    }
                }
                // An older app can't read the signed bytes and only offers Decline.
                if choice.is_some_and(|choice| choice != "decline")
                    && record.request.covers_signing_in()?
                    && !feature_declared(&params, SECRET_SIGN_IN)
                {
                    return Err(causes::missing_client_feature(
                        "elicitation_invalid_choice",
                        "allowing a sign-in with a saved login requires clientFeatures secret-sign-in; without it the card is Decline-only",
                    ));
                }
                if choice.is_some_and(|choice| choice != "decline")
                    && record.request.offers_local_hour()?
                    && !feature_declared(&params, SECRET_HOUR)
                {
                    return Err(causes::missing_client_feature(
                        "elicitation_invalid_choice",
                        "allowing a card with an hour from the yes requires clientFeatures secret-hour; without it the card is Decline-only",
                    ));
                }
                if choice.is_some_and(|choice| choice != "decline")
                    && record.request.offers_program_input()?
                    && !feature_declared(&params, SECRET_PROGRAM_INPUT)
                {
                    return Err(causes::missing_client_feature(
                        "elicitation_invalid_choice",
                        "allowing a program to get a saved password requires clientFeatures secret-program-input; without it the card is Decline-only",
                    ));
                }
                if choice.is_some_and(|choice| choice != "decline")
                    && record.request.offers_grant_hour()
                    && !feature_declared(&params, GRANT_HOUR)
                {
                    return Err(causes::missing_client_feature(
                        "elicitation_invalid_choice",
                        "allowing a card with a permission for an hour from the yes requires clientFeatures grant-hour; without it the card is Decline-only",
                    ));
                }
                if method == "consent.answer"
                    && params.get("envelope_b64url").is_some()
                    && has_fleet_flow_statements(&record.request)
                {
                    return Err(cingulate_decode::FlowInstallSecrets::fleet_envelope_refusal());
                }
                if method == "consent.answer"
                    && record.request.secret_use.is_some()
                    && params.get("signature_b64url").is_some()
                {
                    if !feature_declared(&params, secret_use::FEATURE) {
                        return Err(causes::missing_client_feature(
                            "elicitation_secret_use_envelope_required",
                            "signed secret-use answers require clientFeatures secret-use-envelope",
                        ));
                    }
                    if stamp.paired_answering_device().is_none() {
                        return Err(Refusal::new(
                            "elicitation_invalid_answer",
                            "only a paired phone or Desktop can sign a secret-use answer",
                        ));
                    }
                }
                if let Some(choice) = choice {
                    grant_card::check_list_member(&record, choice, &params)?;
                    match &record.request.grant {
                        Some(cingulate_decode::GrantRequest::Single(_)) => {
                            grant_signature = grant_card::check_answer(choice, &params)?;
                        }
                        Some(grant) => {
                            extended_grant_answer = Some(grant_card::check_extended_answer(
                                grant,
                                choice,
                                &params,
                                stamp.is_alfonso_desktop(),
                            )?);
                        }
                        None => {
                            if params.get("grantSignature").is_some() {
                                return Err(Refusal::new(
                                    "elicitation_invalid_answer",
                                    "grantSignature requires a grant card",
                                ));
                            }
                            if record.request.has_option_grants() {
                                option_signatures = option_grants::check_answer(
                                    &record,
                                    choice,
                                    &params,
                                    &card_answer,
                                )?;
                            } else {
                                flow_grant_signatures =
                                    grant_card::check_flow_answer(&record, choice, &params)?;
                            }
                        }
                    }
                    transient_preview::challenge_member(&record, choice, &params)?;
                }
                let mut confirm_presence = false;
                let sandbox_approval = record.request.sandbox_escape.as_ref().is_some_and(|body| {
                    choice.is_some_and(|choice| {
                        body.approves(choice)
                            && !record.session_choice_not_offered(choice)
                            && card_answer.choice_visible(&record.request, choice)
                    })
                });
                if let Some(choice) = choice.filter(|_| {
                    record.state == State::Pending
                        && record.expires_at_ms.is_none_or(|expiry| expiry > now)
                }) {
                    if record.session_choice_not_offered(choice) {
                        return self.card_answer_refused(
                            &record,
                            cingulate_store::CardAnswerRefusal::ChoiceNotOffered,
                            &grant_names,
                            &secret_use_names,
                            shown,
                        );
                    }
                    if card_answer.hide_option_presence
                        && cingulate_store::option_requires_presence(&record.request, choice)
                    {
                        return self.card_answer_refused(
                            &record,
                            cingulate_store::CardAnswerRefusal::ChoiceNotOffered,
                            &grant_names,
                            &secret_use_names,
                            shown,
                        );
                    }
                    // Check the preview challenge before any presence prompt;
                    // it is checked again just before the answer commits.
                    if let Some(refusal) =
                        self.preview_challenge_refusal(stamp, &record, choice, &params)
                    {
                        return self.card_answer_refused(
                            &record,
                            refusal,
                            &grant_names,
                            &secret_use_names,
                            shown,
                        );
                    }
                    card_answer
                        .include_worktrees(&record.request, choice)
                        .map_err(|refusal| store_error(cingulate_store::Error::Refused(refusal)))?;
                    match card_answer.check(&record, choice) {
                        Err(refusal) => {
                            return self.card_answer_refused(
                                &record,
                                refusal,
                                &grant_names,
                                &secret_use_names,
                                shown,
                            )
                        }
                        // The signature says whether the device asked the person before
                        // it signed, so it is checked instead of asking once more.
                        Ok(required) if option_signatures.is_some() => {
                            verify_signature = Some(required)
                        }
                        Ok(required) if required && (stamp.is_alfonso_desktop() || paired_app) => {
                            // Check the ordinary answer fields before asking the person.
                            if record.request.kind != "config_plan"
                                && (params.get("statement").is_some()
                                    || (record.request.secret_use.is_none()
                                        && params.get("signature_b64url").is_some()))
                            {
                                return Err(invalid(
                                    "statement and signature_b64url require config_plan",
                                ));
                            }
                            if (!paired_app || !record.request.is_secret_card())
                                && params.get("envelope_b64url").is_some()
                            {
                                return Err(Refusal::new(
                                    "invalid_params",
                                    "envelope_b64url requires a vault approval card",
                                ));
                            }
                            record.request.answer_inputs(choice, params.get("inputs"))?;
                            confirm_presence = true;
                        }
                        Ok(_) => {}
                    }
                }
                let choice_only = record.request.vault_access.is_some()
                    || record.request.vault_recovery_passkey.is_some()
                    || (stamp.is_alfonso_desktop()
                        && record.request.allows_trusted_desktop_vault_answer());
                if method == "consent.answer"
                    && choice_only
                    && params.as_object().is_some_and(|fields| {
                        fields.keys().any(|key| {
                            !(answers_every_card(key)
                                // The app may have checked under a setting that
                                // has changed since.
                                || (key == "userPresence"
                                    && (record.requires_presence()
                                        || record.request.is_everyday())
                                    && !stamp.is_alfonso_desktop())
                                || (matches!(
                                    key.as_str(),
                                    "grantSignatures" | "grantListSignature"
                                ) && flow_grant_signatures.is_some()))
                        })
                    })
                {
                    return Err(Refusal::new(
                        "invalid_params",
                        format!(
                            "{} answers take only an id, a choice and clientFeatures",
                            record.request.kind
                        ),
                    ));
                }
                if sandbox_approval
                    && !stamp.is_alfonso_desktop()
                    && !paired_app
                    && !(stamp.production_peer_build && stamp.paired_phone_device().is_some())
                    && !record.requires_presence()
                {
                    return Err(Refusal::new(
                        "peer_build_not_production",
                        format!(
                            "{} requires a verified production phone connection",
                            choice.expect("sandbox approval choice")
                        ),
                    ));
                }
                if confirm_presence || verify_signature.is_some() {
                    if sandbox_approval {
                        sandbox_always = Some(choice == Some("always_programs"));
                    }
                    presence_card = Some(Box::new(record));
                }
            }
        }
        if method == "consent.answer" && !option_group {
            if let Some(record) = store
                .get(id.expect("answer id"), now)
                .map_err(store_error)?
            {
                let choice = choice.expect("choice");
                if record
                    .request
                    .options
                    .iter()
                    .any(|option| option.id == choice && option.group == Some(OptionGroup::Danger))
                {
                    return Err(causes::missing_client_feature(
                        "elicitation_option_group_required",
                        format!("choice {choice} is in the danger option group; declare clientFeatures option-group"),
                    ));
                }
            }
        }
        let (guard, now) = 'proof: {
            let Some(card) = presence_card.as_deref() else {
                break 'proof (guard, now);
            };
            // A prompt can outlast the card. Let other operations use the store
            // while it is open, then let the normal answer path recheck state
            // and expiry against the current time before granting anything.
            drop(guard);
            if let Some((signatures, required)) = option_signatures.as_ref().zip(verify_signature) {
                let (choice, ticks) = (choice.expect("choice"), card_answer.selections);
                let signed_by = self
                    .signed_by(card, choice, ticks, signatures, required)
                    .await?;
                // Where the check is needed, a first key that signed something else gets
                // the same refusal as one that can't be checked.
                if matches!(signed_by, SignedBy::SomethingElse { tap } if tap || !required) {
                    return Err(Refusal::new(
                        "elicitation_invalid_answer",
                        "the signature is over something else than this answer takes; read what to sign again",
                    ));
                }
                let guard = self.inner.store.lock().await;
                let now = self.inner.options.clock.now_ms();
                signed_with_tap = matches!(signed_by, SignedBy::Tap | SignedBy::TapRefused);
                let tapped =
                    signed_by == SignedBy::Tap && self.tap_is_enough(card, choice, ticks)?;
                // An accepted tap proves no check. If the open card has begun to ask for one
                // meanwhile, the store refuses the answer.
                if !tapped && (required || signed_with_tap) {
                    card_answer.presence = cingulate_store::PresenceProof::Signature {
                        card,
                        verified: signed_by == SignedBy::Check,
                    };
                }
                break 'proof (guard, now);
            }
            let own_check = card
                .request
                .options
                .iter()
                .find(|option| option.require_presence && Some(option.id.as_str()) == choice);
            let confirmed = if let Some(option) = own_check {
                // Name the one choice, because the card itself needs no check.
                // Without a signature it counts on this computer only.
                let label = option.local_label.as_ref().unwrap_or(&option.label);
                confirm_card_text(ctx, label).await
            } else if let Some(always) = sandbox_always {
                // The card's title speaks of one command, so it can't stand for
                // the lasting choice.
                let confirmed = confirm_sandbox_escape(ctx, always).await;
                if !confirmed && !paired_app {
                    return Err(Refusal::new(
                        "elicitation_sandbox_escape_approval_required",
                        "The command didn't run. Verifying it's you didn't complete.",
                    )
                    .reason("operator_confirmation_not_confirmed"));
                }
                confirmed
            } else if paired_app {
                confirm_card_text(ctx, &card.request.title).await
            } else {
                confirm_card.await
            };
            verified_presence |= confirmed;
            card_answer.presence = cingulate_store::PresenceProof::Desktop { card, confirmed };
            let guard = self.inner.store.lock().await;
            (guard, self.inner.options.clock.now_ms())
        };
        let store = guard
            .as_ref()
            .ok_or_else(|| self.store_not_open("consent_unavailable"))?;
        let mut events = if matches!(
            method,
            "consent.get"
                | "consent.answers"
                | "consent.outcomes"
                | "consent.list_pending"
                | "consent.answer"
                | "consent.withdraw"
                | "consent.detach"
                | "consent.release_inputs"
        ) {
            store.sweep(now).map_err(store_error)?
        } else {
            vec![]
        };
        let result: Reply = (|| {
            Ok(match method {
                "consent.get" if operator_surface => {
                    let record = recovery_transfer::answer_record(
                        store,
                        id.expect("get id"),
                        now,
                        stamp,
                        &params,
                    )?
                    .ok_or_else(|| {
                        Refusal::new("elicitation_not_found", "elicitation not found")
                    })?;
                    let value = self.project_phone(
                        &record,
                        self.block_until(&record.elicitation_id),
                        transient_preview::once_declared(&params),
                    );
                    let mut value = surface_options(
                        secret_use::project(
                            // Stored by another version, with a payload that this
                            // one refuses. A watch then reports the card as removed.
                            grant_card::project(value, &record, &grant_names, shown).map_err(
                                |_| {
                                    cingulate_store::report_unreadable(&record.elicitation_id);
                                    Refusal::new("elicitation_not_found", "elicitation not found")
                                },
                            )?,
                            &record,
                            &secret_use_names,
                        ),
                        shown,
                        &record,
                    );
                    signature_list::mark(&mut value, &record, &list_modules, shown);
                    value
                }
                "consent.get" => {
                    // The card that was open under the key can have expired just now.
                    let newest = match params["dedup_key"].as_str() {
                        Some(key) => store
                            .newest_under_key(&card_owner, key)
                            .map_err(store_error)?,
                        None => None,
                    };
                    let id = newest.as_deref().or(id).expect("get id");
                    store
                        .get_owned_inputs(&card_owner, id, now)
                        .map_err(store_error)?
                        .requester_inputs_wire(self.block_until(id))
                }
                "consent.release_inputs" => {
                    store
                        .release_inputs(&stamp.owner(), id.expect("release id"))
                        .map_err(store_error)?;
                    json!({"released":true})
                }
                "consent.answers" => serde_json::to_value(
                    if all_scopes {
                        store.answers_of_module(stamp.label(), cursor, now)
                    } else {
                        store.answers(&card_owner, cursor, now)
                    }
                    .map_err(store_error)?,
                )
                .expect("feed serialization"),
                "consent.outcomes" => {
                    serde_json::to_value(store.outcomes(cursor, now).map_err(store_error)?)
                        .expect("feed serialization")
                }
                "consent.ack" => {
                    if all_scopes {
                        store.ack_of_module(stamp.label(), cursor)
                    } else {
                        store.ack(&card_owner, cursor)
                    }
                    .map_err(store_error)?;
                    json!({"ok":true})
                }
                "consent.report_execution" => self.project(
                    &store
                        .report_execution(
                            &card_owner,
                            id.expect("report id"),
                            execution.expect("execution"),
                            reason,
                            now,
                        )
                        .map_err(store_error)?,
                    false,
                ),
                "consent.withdraw" => {
                    let reason = withdrawal_reason(&params)?;
                    let mutation = store
                        .withdraw_with_reason(&card_owner, id.expect("withdraw id"), reason, now)
                        .map_err(store_error)?;
                    events.extend(mutation.settlements);
                    // A card that was already answered comes back unchanged,
                    // as consent.get shows it, stored answer uptime included.
                    mutation
                        .value
                        .requester_read_wire(self.block_until(&mutation.value.elicitation_id))
                }
                "consent.detach" => {
                    let mutation = store
                        .detach(&card_owner, id.expect("detach id"), session_ended, now)
                        .map_err(store_error)?;
                    events.extend(mutation.settlements);
                    let mut value = self.project(&mutation.value, false);
                    // Only the consent.detach reply carries `detached: true`; get,
                    // await, answers, withdraw and outcomes never show it. It is
                    // absent when the card settled before it was ever detached,
                    // which means no late-answer notice will follow.
                    if mutation.value.detached {
                        value["detached"] = json!(true);
                    }
                    value
                }
                "consent.list_pending" => {
                    let after = params
                        .get("continuation")
                        .filter(|value| !value.is_null())
                        .map(|value| -> Result<(i64, String), Refusal> {
                            let id = text(value, "elicitation_id")?.to_owned();
                            let created = if value.get("created_at_ms").is_some() {
                                integer(value, "created_at_ms")?
                            } else {
                                // Accept the previous release's expiry cursor, but
                                // resume at that card's position in creation order.
                                integer(value, "expires_at_ms")?;
                                if let Some(record) = store.get_phone(&id, now).map_err(store_error)?.filter(|record| {
                                    stamp.card_visible(record, &params)
                                }) {
                                    record.created_at_ms
                                } else if let Some(record) = store.access_get(&id).map_err(store_error)? {
                                    record.created_at_ms
                                } else {
                                    return Err(invalid("legacy continuation card is no longer retained; restart the list").reason("legacy_continuation"));
                                }
                            };
                            Ok((created, id))
                        })
                        .transpose()?;
                    // Snapshot deadlines once so the revision and every rendered
                    // blockUntilMs describe the same waiter state.
                    let blocks: std::collections::BTreeMap<_, _> = self
                        .inner
                        .waiters
                        .lock()
                        .expect("waiter lock")
                        .cards
                        .iter()
                        .filter_map(|(id, waiters)| {
                            waiters
                                .values()
                                .map(|w| w.deadline)
                                .max()
                                .map(|until| (id.clone(), until))
                        })
                        .collect();
                    let current = store.pending_revision().map_err(store_error)?;
                    let mut revision = format!(
                        "pending-v1:{current}:{:x}",
                        Sha256::digest(
                            serde_json::to_vec(&blocks).expect("deadline serialization")
                        )
                    );
                    // Switching option-group support changes the visible options,
                    // so a cached list with danger options hidden cannot stand in
                    // for a fresh list that includes them (or vice versa).
                    if option_group {
                        revision.push_str(":option-group");
                    }
                    let folder_choice = feature_declared(&params, access::FOLDER_CHOICE);
                    if folder_choice {
                        revision.push_str(":folder-choice");
                    }
                    if secret_use && stamp.is_vault_statement_approver() {
                        revision.push_str(":secret-use");
                        if feature_declared(&params, secret_use::FEATURE) {
                            revision.push_str(&format!(
                                ":secret-use-envelope:{:x}",
                                Sha256::digest(
                                    serde_json::to_vec(&secret_use_names.secret_use)
                                        .expect("names serialization")
                                )
                            ));
                        }
                        if feature_declared(&params, FLOW_ENTRY_STATEMENTS) {
                            revision.push_str(":flow-install-entry-statements");
                        }
                        if feature_declared(&params, FLOW_INSTALL_FLEET_STATEMENTS) {
                            revision.push_str(":flow-install-fleet-statements");
                        }
                        // Served grant rows carry computer names, so a name
                        // change must change the revision too.
                        if feature_declared(&params, FLOW_INSTALL_GRANTS) {
                            revision.push_str(&format!(
                                ":flow-install-grants:{:x}",
                                Sha256::digest(
                                    serde_json::to_vec(&grant_names).expect("names serialization")
                                )
                            ));
                        }
                    }
                    if feature_declared(&params, card_features::SANDBOX_ESCAPE) {
                        revision.push_str(":sandbox-escape");
                        if shown.sandbox_escape_always {
                            revision.push_str(":always");
                            if shown.sandbox_escape_always_label {
                                revision.push_str("-label");
                            }
                        }
                    }
                    if stamp.vault_access_visible(&params) {
                        revision.push_str(":vault-access");
                    }
                    if stamp.transfer_route(&params).is_some() {
                        revision.push_str(":vault-recovery-transfer");
                    }
                    if stamp.vault_recovery_passkey_visible(&params) {
                        revision.push_str(":vault-recovery-passkey");
                        // The card's sentence holds the computer's name, which may
                        // only be known after the app's last read.
                        let computers = &secret_use_names.recovery_passkey;
                        if !computers.is_empty() {
                            revision.push_str(&format!(
                                ":{:x}",
                                Sha256::digest(
                                    serde_json::to_vec(computers).expect("names serialization")
                                )
                            ));
                        }
                    }
                    if stamp.grant_card_visible(&params, false, false) {
                        revision.push_str(&format!(
                            ":grant-card:{:x}",
                            Sha256::digest(
                                serde_json::to_vec(&grant_names).expect("names serialization")
                            )
                        ));
                    }
                    if stamp.grant_card_visible(&params, true, false) {
                        revision.push_str(":grant-card-groups");
                    }
                    if stamp.grant_card_visible(&params, false, true) {
                        revision.push_str(":grant-card-secrets");
                    }
                    if feature_declared(&params, GRANT_CARD_ALTERNATIVES) {
                        revision.push_str(":grant-card-alternatives");
                    }
                    if feature_declared(&params, GRANT_CARD_BATCH) {
                        revision.push_str(":grant-card-batch");
                    }
                    if feature_declared(&params, card_features::CONFIG_PLAN)
                        && stamp.config_plan_answer_route().is_some()
                    {
                        revision.push_str(":config-plan");
                    }
                    // The same card differs for the two readers, so their cached
                    // lists must not stand in for each other.
                    if feature_declared(&params, card_features::CONFIG_PLAN)
                        && shown.config_plan_files
                        && stamp.config_plan_answer_route().is_some()
                    {
                        revision.push_str(":config-plan-files");
                    }
                    if shown.option_presence {
                        revision.push_str(":option-presence");
                    }
                    if shown.option_grants {
                        revision.push_str(&format!(
                            ":option-grant:{:x}",
                            Sha256::digest(
                                serde_json::to_vec(&grant_names).expect("names serialization")
                            )
                        ));
                    }
                    let preview_once = transient_preview::once_declared(&params);
                    if preview_once {
                        revision.push_str(":transient-preview-once");
                    } else if feature_declared(&params, transient_preview::FEATURE) {
                        revision.push_str(":transient-preview");
                    }
                    // Permission asks show names that are looked up for each
                    // read, so a name that was missing before is a change.
                    access_names.append_revision(store, current, &mut revision)?;
                    let served_time = feature_declared(&params, SERVED_TIME_FEATURE);
                    if served_time {
                        revision.push_str(":served-time");
                    }
                    // An updated module changes no card, but it can change what
                    // the cards say about one signature for all of them.
                    if !list_modules.is_empty() {
                        revision.push_str(":signature-list");
                        for module in &list_modules {
                            revision.push_str(&format!(":{module}"));
                        }
                    }
                    if after.is_none()
                        && params.get("if_revision").and_then(Value::as_str) == Some(&revision)
                    {
                        return Ok(json!({"unchanged":true,"revision":revision}));
                    }
                    let page = pending_list::page(
                        store,
                        after.as_ref(),
                        now,
                        &revision,
                        &self.inner.unlisted,
                        |listed| {
                            let mut value = match listed {
                                Listed::Card(record) if !stamp.card_visible(&record, &params) => {
                                    return Ok(None);
                                }
                                Listed::Card(record) => {
                                    let value = self.project_phone(
                                        &record,
                                        blocks.get(&record.elicitation_id).copied(),
                                        preview_once,
                                    );
                                    // One card that this version refuses must not
                                    // take the others off the list.
                                    let Ok(value) =
                                        grant_card::project(value, &record, &grant_names, shown)
                                    else {
                                        cingulate_store::report_unreadable(&record.elicitation_id);
                                        return Ok(None);
                                    };
                                    let mut value =
                                        secret_use::project(value, &record, &secret_use_names);
                                    signature_list::mark(&mut value, &record, &list_modules, shown);
                                    surface_options(value, shown, &record)
                                }
                                Listed::Ask(record) => Self::access_phone_wire(
                                    &record,
                                    blocks.get(&record.elicitation_id).copied(),
                                    &access_names.by_agent,
                                    folder_choice,
                                ),
                            };
                            cingulate_store::omit_package_bodies(&mut value);
                            if served_time {
                                value["servedAtMs"] = json!(now);
                            }
                            Ok(Some(value))
                        },
                    )?;
                    let mut reply = json!({"records":page.records,"revision":revision});
                    if let Some(continuation) = page.continuation {
                        reply["continuation"] = continuation;
                    }
                    reply
                }
                "consent.answer" => {
                    let record = recovery_transfer::answer_record(
                        store,
                        id.expect("answer id"),
                        now,
                        stamp,
                        &params,
                    )?;
                    // A challenge dropped while a presence prompt was open, because the
                    // card was settled or got another preview, no longer approves.
                    if let Some((card, refusal)) = record.as_ref().and_then(|card| {
                        self.preview_challenge_refusal(
                            stamp,
                            card,
                            choice.expect("choice"),
                            &params,
                        )
                        .map(|refusal| (card, refusal))
                    }) {
                        return self.card_answer_refused(
                            card,
                            refusal,
                            &grant_names,
                            &secret_use_names,
                            shown,
                        );
                    }
                    let config = record
                        .as_ref()
                        .is_some_and(|r| r.request.kind == "config_plan");
                    let secret_card = record.as_ref().is_some_and(|r| r.request.is_secret_card());
                    let secret_use_card = record
                        .as_ref()
                        .is_some_and(|r| r.request.secret_use.is_some());
                    let sandbox_escape = record
                        .as_ref()
                        .is_some_and(|r| r.request.sandbox_escape.is_some());
                    let signed_field = |field: &str| {
                        params
                            .get(field)
                            .map(|v| {
                                v.as_str()
                                    .ok_or_else(|| invalid(format!("{field} must be a string")))
                            })
                            .transpose()
                    };
                    let provenance = cingulate_store::AnswerProvenance {
                        device: if secret_card || sandbox_escape {
                            stamp.paired_answering_device()
                        } else {
                            stamp.answering_device()
                        },
                        surface: stamp.operator_app.as_ref().map(|_| "operator_app"),
                    };
                    let mutation = if config {
                        let route = stamp.config_plan_answer_route().ok_or_else(|| {
                            Refusal::new(
                                "elicitation_config_plan_required",
                                "config_plan requires the verified local Desktop or a paired device",
                            )
                        })?;
                        if card_answer.include_worktrees.is_some() {
                            return Err(Refusal::new(
                                "elicitation_invalid_choice",
                                "includeWorktrees is not allowed for this choice",
                            ));
                        }
                        if params.get("inputs").is_some() {
                            return Err(Refusal::new(
                                "elicitation_invalid_answer",
                                "config_plan cannot carry inputs",
                            ));
                        }
                        if params.get("envelope_b64url").is_some() {
                            return Err(invalid("envelope_b64url is not a config_plan answer"));
                        }
                        store.answer_config_plan_with_presence(
                            id.expect("answer id"),
                            cingulate_store::ConfigPlanAnswer {
                                choice: choice.expect("choice"),
                                route: Some(route),
                                statement: signed_field("statement")
                                    .map_err(|_| route.statement_kind_refusal())?,
                                signature: signed_field("signature_b64url")?,
                                expected_round: params
                                    .get("expectedRound")
                                    .map(|value| {
                                        value.as_u64().ok_or_else(|| {
                                            invalid("expectedRound must be a nonnegative integer")
                                                .reason("param_type")
                                        })
                                    })
                                    .transpose()?
                                    .unwrap_or(0),
                            },
                            match card_answer.presence {
                                PresenceProof::Desktop { confirmed, .. } => {
                                    PersonCheck::of(confirmed)
                                }
                                _ if verified_presence => PersonCheck::Passed,
                                _ => PersonCheck::NotAsked,
                            },
                            now,
                        )
                    } else if let Some(signature) = &grant_signature {
                        store.approve_grant(id.expect("answer id"), provenance, signature, now)
                    } else if let Some(answer) = &extended_grant_answer {
                        use cingulate_store::GrantApproval;
                        let approval = match answer {
                            grant_card::ExtendedAnswer::ChoiceOnly => GrantApproval::None,
                            grant_card::ExtendedAnswer::Local(fields) => GrantApproval::Local(fields),
                            grant_card::ExtendedAnswer::Signatures(signatures) => GrantApproval::GrantCard(signatures),
                            grant_card::ExtendedAnswer::Hour(signature, issued_at_ms) => GrantApproval::Hour(signature, *issued_at_ms),
                        };
                        store.answer_grant_card(id.expect("answer id"), choice.expect("choice"), provenance, approval, now)
                    } else {
                        // An unknown card is `not_found`, whatever its answer would have
                        // carried.
                        if record.is_some()
                            && (params.get("statement").is_some()
                                || (!secret_use_card && params.get("signature_b64url").is_some()))
                        {
                            return Err(invalid(
                                "statement and signature_b64url require config_plan",
                            ));
                        }
                        let secret_use_signature = params
                            .get("signature_b64url")
                            .map(|value| {
                                value.as_str().ok_or_else(|| {
                                    Refusal::new(
                                        "elicitation_invalid_answer",
                                        "signature_b64url must be a string",
                                    )
                                })
                            })
                            .transpose()?;
                        let envelope = params
                            .get("envelope_b64url")
                            .map(|v| {
                                v.as_str().ok_or_else(|| {
                                    if secret_use_signature.is_some() {
                                        Refusal::new(
                                            "elicitation_invalid_answer",
                                            "envelope_b64url must be a string",
                                        )
                                    } else {
                                        invalid("envelope_b64url must be a string").reason("param_type")
                                    }
                                })
                            })
                            .transpose()?;
                        if let Some(signatures) = &flow_grant_signatures {
                            if params.get("inputs").is_some() {
                                return Err(Refusal::new(
                                    "elicitation_invalid_answer",
                                    "an automation install approval cannot carry inputs",
                                ));
                            }
                            store.approve_flow_install_grants(
                                id.expect("answer id"),
                                choice.expect("choice"),
                                provenance,
                                envelope,
                                card_answer,
                                signatures,
                                now,
                            )
                        } else if let Some(signatures) = &option_signatures {
                            store.answer_signed_options(
                                id.expect("answer id"),
                                choice.expect("choice"),
                                provenance,
                                envelope,
                                params.get("inputs"),
                                card_answer,
                                signatures,
                                now,
                            )
                        } else if secret_use_card {
                            store.answer_secret_use(
                                id.expect("answer id"),
                                choice.expect("choice"),
                                provenance,
                                envelope,
                                secret_use_signature,
                                params.get("inputs"),
                                card_answer,
                                secret_use_names.program_input.as_deref(),
                                now,
                            )
                        } else {
                            store.answer_with_card_picks(
                                id.expect("answer id"),
                                choice.expect("choice"),
                                provenance,
                                envelope,
                                params.get("inputs"),
                                card_answer,
                                now,
                            )
                        }
                    }
                    .map_err(store_error)?;
                    events.extend(mutation.settlements);
                    match mutation.value {
                        AnswerOutcome::NotFound => json!({"ok":false,"code":"not_found"}),
                        AnswerOutcome::RoundChanged { current_round } => {
                            json!({"ok":false,"code":"round_changed","detail":{"currentRound":current_round}})
                        }
                        AnswerOutcome::StatementReused => {
                            json!({"ok":false,"code":"statement_reused"})
                        }
                        AnswerOutcome::Conflict(record) => {
                            json!({"ok":false,"code":"conflict","elicitation":surface_options(secret_use::project(grant_card::project(self.project(&record, true), &record, &grant_names, shown)?, &record, &secret_use_names), shown, &record)})
                        }
                        AnswerOutcome::CardRefused { record, refusal }
                            if stamp.card_visible(&record, &params) =>
                        {
                            let tap_refused = signed_with_tap
                                && refusal == cingulate_store::CardAnswerRefusal::PresenceRequired;
                            let mut reply = self.card_answer_refused(
                                &record,
                                refusal,
                                &grant_names,
                                &secret_use_names,
                                shown,
                            )?;
                            if tap_refused {
                                reply["message"] = json!(option_grants::TAP_REFUSED);
                            }
                            reply
                        }
                        AnswerOutcome::CardRefused { .. } => json!({"ok":false,"code":"not_found"}),
                        AnswerOutcome::Answered(record) => {
                            // The answer may have saved a signed permission, and an idle
                            // publisher waits only for this. Without one it finds nothing.
                            self.inner.fleet_records.wake();
                            json!({"ok":true,"alreadyAnswered":false,"elicitation":surface_options(secret_use::project(grant_card::project(self.project(&record, true), &record, &grant_names, shown)?, &record, &secret_use_names), shown, &record)})
                        }
                        AnswerOutcome::AlreadyAnswered(record) => {
                            json!({"ok":true,"alreadyAnswered":true,"elicitation":surface_options(secret_use::project(grant_card::project(self.project(&record, true), &record, &grant_names, shown)?, &record, &secret_use_names), shown, &record)})
                        }
                    }
                }
                _ => unreachable!("known operation"),
            })
        })();
        self.note_writes(store);
        // Drop settled cards' preview text and challenges before the store
        // lock is released, in the same step as the settlement commit.
        self.previews().forget_settled(&events);
        drop(guard);
        // A read/answer refusal can follow an independently committed sweep.
        // Its retractions must still be delivered before returning that refusal.
        self.settlements(&events).await;
        result
    }

    async fn await_card(&self, owner: &str, id: &str, timeout: i64) -> Reply {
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
            // Mark old wakes before reading, not after: a commit between this
            // read and sleeping must remain observable on the watch channel.
            receiver.borrow_and_update();
            let guard = self.inner.store.lock().await;
            let store = guard
                .as_ref()
                .ok_or_else(|| self.store_not_open("consent_unavailable"))?;
            let now = self.inner.options.clock.now_ms();
            let events = store.sweep(now).map_err(store_error)?;
            let result = store.get_owned_inputs(owner, id, now).map_err(store_error);
            self.note_writes(store);
            drop(guard);
            self.settlements(&events).await;
            let record = result?;
            let until = record
                .expires_at_ms
                .map_or(deadline, |expiry| deadline.min(expiry));
            if record.state != State::Pending || now >= until || wait.is_over() {
                drop(registration);
                return Ok(record.requester_inputs_wire(self.block_until(id)));
            }
            tokio::select! {
                _ = receiver.changed() => {},
                _ = self.inner.options.clock.sleep_until(until) => {},
                _ = wait.end() => {},
            }
        }
    }
}

#[async_trait]
impl ModuleHandler for Handler {
    fn config_declaration(&self) -> Option<config::ConfigDeclareRequest> {
        Some(settings::declaration())
    }

    async fn config_review(
        &self,
        request: config::ConfigReviewRequest,
    ) -> config::ConfigReviewReply {
        settings::review(request)
    }

    async fn config_apply(&self, view: config::ConfigView) -> Result<(), Vec<String>> {
        self.settings_delivered(&view).await
    }

    async fn config_files(&self) {
        self.settings_unsupported().await;
    }

    async fn on_config_state(&self, state: config::ConfigState) {
        self.settings_state(&state).await;
    }

    async fn on_config_error(&self, error: config::ConfigError) {
        self.settings_failed(&error).await;
    }

    // Approvals has no settings for a project, so news about one says nothing about
    // the person's own.
    async fn on_project_config_state(&self, _: String, _: config::ConfigState) {}
    async fn on_project_config_error(&self, _: String, _: config::ConfigError) {}

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let stamp = self
            .inner
            .routes
            .lock()
            .expect("route lock")
            .get(&ctx.route_handle())
            .cloned()
            .unwrap_or_default();
        let method = request_pools::method(&body);
        let _unfinished = self.count_call(method.as_deref());
        if let Some(refusal) =
            request_pools::refuse_unclassified_wait(method.as_deref(), body.len())
        {
            return refusal_outcome(&stamp, &body, refusal);
        }
        if method.as_deref() == Some(WATCH_PENDING) {
            // The watch watches ctx.cancelled() itself and ends with Streamed.
            return self.handle_watch_stamped(&stamp, &body, &ctx).await;
        }
        if method.as_deref() == Some("presence.watch") {
            return self
                .handle_presence_watch_stamped(&stamp, &body, &ctx)
                .await;
        }
        tokio::select! {
            result = self.handle_envelope(&stamp, &body, Some(&ctx)) => result,
            _ = ctx.cancelled() => refusal_outcome(&stamp, &body, Refusal::new("cancelled", "request cancelled")),
        }
    }
    fn request_pools(&self) -> RequestPools {
        request_pools::pools()
    }
    async fn on_hello_ack(&self, ack: &ModuleHelloAckBody) {
        self.hello_ack(ack).await;
    }
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        self.inner
            .routes
            .lock()
            .expect("route lock")
            .insert(req.handle, Stamp::from_bind(req));
        BindDecision::accept()
    }
    async fn on_route_gone(&self, handle: &RouteHandle) {
        self.inner.routes.lock().expect("route lock").remove(handle);
    }
    async fn health_answer(&self) -> HealthAnswer {
        let (report, causes) = self.measured_health();
        HealthAnswer::new(report).with_causes(causes)
    }
    async fn on_draining_notice(&self, notice: DrainNotice) {
        self.wind_down(notice.accepting).await;
    }
    async fn on_draining(&self, _reason: RouteCloseReason, _deadline: SystemTime) {
        self.wind_down(false).await;
    }
    async fn on_connection_end(&self, _end: ConnectionEnd) {
        self.stop_watches();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cingulate_store::ScopeIdentity;
    use subc_protocol::{session::HealthStatus, BindIdentity, RouteTarget};

    #[derive(Clone)]
    struct LogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct UnusedSink;

    #[async_trait]
    impl pending_watch::WatchSink for UnusedSink {
        async fn emit(&self, _: Vec<u8>) -> Result<(), String> {
            panic!("refused watches must not emit")
        }

        async fn ended(&self) {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn refusal_diagnostics_bound_identifiers_and_skip_oversized_json() {
        let token = diagnostic_token(&format!("method\n\u{009f}{}", "x".repeat(1000)));
        assert_eq!(token.len(), 64);
        assert!(token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        let oversized = serde_json::to_vec(&json!({"method":"consent.request","params":{"kind":"consent","private":"x".repeat(MAX_FRAME_BYTES)}})).unwrap();
        assert!(refusal_context(&oversized).is_null());
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        match handler.handle_stamped(&Stamp::default(), &oversized).await {
            HandlerOutcome::Error { code, .. } => assert_eq!(code, "elicitation_request_too_large"),
            other => panic!("expected size refusal, got {other:?}"),
        }
        let malformed = br#"{"method":"private-method","params":{},"private-key":"private-value""#;
        match handler.handle_stamped(&Stamp::default(), malformed).await {
            HandlerOutcome::Error { message, .. } => {
                assert_eq!(message, "request envelope fields are invalid")
            }
            other => panic!("expected envelope refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn request_refusals_log_fixed_reasons_without_private_data() {
        let dir = tempfile::tempdir().expect("scratch directory");
        let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        handler
            .hello_ack(&ModuleHelloAckBody {
                negotiated_ver: 1,
                subc_ops: vec![],
                subc_capabilities: vec![],
                storage: Some(serde_json::to_value(&descriptor).unwrap()),
                machine_id: Some("local-machine".into()),
                resume_token: None,
            })
            .await;
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
        let stamp = Stamp {
            principal: Some("reserved:cerebellum".into()),
            carried_agent_id: "stamped-agent".into(),
            scope: Some(
                serde_json::from_value(json!({
                    "owner":{"kind":"reserved","module_id":"prefrontal"},
                    "ref":"head:alf", "scope_epoch":7, "kind":"head",
                    "attributes":{"agent_id":"stamped-agent"}, "owner_authorized":true
                }))
                .unwrap(),
            ),
            ..Stamp::default()
        };
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/secret-use-approval-v1/secret-approval-v1.json"
        ))
        .unwrap();
        let statement = &vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vector| vector["case"] == "approval")
            .unwrap()["statements"][0];
        let secret_request = json!({"kind":"secret_use", "secret_use":{"items":[{
            "request_id":statement["request_id"], "statement_b64url":statement["statement_b64url"]
        }]}});
        let mut unknown_request: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
        ))
        .unwrap();
        unknown_request["at_console"] = json!("PRIVATE_CONSOLE");
        unknown_request["prompt"] = json!("PRIVATE_PROMPT");

        let bytes = Arc::new(StdMutex::new(Vec::new()));
        let buffer = LogBuffer(bytes.clone());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || buffer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        for (params, reason, expected_message) in [
            (
                secret_request,
                "agent_id_mismatch",
                "secret use agent_id must match the stamped agent_id",
            ),
            (
                unknown_request,
                "envelope_invalid",
                "consent request fields are invalid",
            ),
        ] {
            let result = handler
                .handle_stamped(
                    &stamp,
                    &serde_json::to_vec(&json!({"method":"consent.request", "params":params}))
                        .unwrap(),
                )
                .await;
            match result {
                HandlerOutcome::Error { code, message } => {
                    assert_eq!(code, "elicitation_invalid_request");
                    assert_eq!(message, expected_message);
                    // The transport error envelope contains only code and message.
                    let reply =
                        serde_json::to_vec(&json!({"error":{"code":code,"message":message}}))
                            .unwrap();
                    assert_eq!(
                        reply,
                        format!(r#"{{"error":{{"code":"elicitation_invalid_request","message":"{expected_message}"}}}}"#).as_bytes()
                    );
                    let reply: Value = serde_json::from_slice(&reply).unwrap();
                    assert!(reply["error"].get("reason").is_none());
                }
                other => panic!("expected refusal, got {other:?}"),
            }
            let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
            assert_eq!(log.lines().count(), 1, "{log}");
            assert!(
                log.contains("request refused") && log.contains("consent.request"),
                "{log}"
            );
            assert!(log.contains(&format!("reason=Some({reason:?})")), "{log}");
            for private in [
                statement["statement_b64url"].as_str().unwrap(),
                "agent-A",
                "PRIVATE_CONSOLE",
                "PRIVATE_PROMPT",
                expected_message,
            ] {
                assert!(!log.contains(private), "private data in log: {log}");
            }
            bytes.lock().unwrap().clear();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_outage_of_the_store_logs_its_start_and_its_end_only() {
        let bytes = Arc::new(StdMutex::new(Vec::new()));
        let buffer = LogBuffer(bytes.clone());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || buffer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let dir = tempfile::tempdir().expect("scratch directory");
        let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
        let handler = Handler::new(Options::default());
        handler.try_open(&descriptor).await.unwrap();
        let path = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
        let other = rusqlite::Connection::open(path).unwrap();
        let count = |text: &str| {
            let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
            log.lines().filter(|line| line.contains(text)).count()
        };
        for outage in 1..=2 {
            other
                .execute_batch("ALTER TABLE access_notices RENAME TO away")
                .unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(count("consent sweep failed"), outage);
            assert_eq!(handler.health_report().status, HealthStatus::Degraded);
            other
                .execute_batch("ALTER TABLE away RENAME TO access_notices")
                .unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(count("consent sweep works again"), outage);
            assert_eq!(handler.health_report().status, HealthStatus::Ok);
        }
    }

    #[tokio::test]
    async fn refusals_log_safe_context_once_and_successes_do_not() {
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let buffer = LogBuffer(bytes.clone());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || buffer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        let stamp = Stamp {
            principal: Some("reserved:aft".into()),
            scope: Some(
                serde_json::from_value(json!({
                    "owner":{"kind":"reserved","module_id":"prefrontal"},
                    "ref":"head:alf", "scope_epoch":7, "kind":"head",
                    "attributes":{}, "owner_authorized":true
                }))
                .unwrap(),
            ),
            ..Stamp::default()
        };
        let request = json!({"method":"consent.request", "params":{
            "kind":"secret_use", "secret_use":{"items":[
                {"request_id":"vault-123", "statement_b64url":"SENTINEL_PRIVATE"},
                {"request_id":"vault-456", "statement_b64url":"SENTINEL_PRIVATE"}
            ]}, "record_json":"SENTINEL_PRIVATE"
        }});
        let result = handler
            .handle_stamped(&stamp, &serde_json::to_vec(&request).unwrap())
            .await;
        assert!(
            matches!(result, HandlerOutcome::ErrorWithDetail { ref code, .. } if code == "consent_unavailable")
        );
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        for field in [
            "INFO",
            "consent.request",
            "consent_unavailable",
            "database_unavailable",
            "reserved:aft",
            "secret_use",
            "head",
            "head:alf",
            "7",
            "vault-123",
            "vault-456",
        ] {
            assert!(log.contains(field), "missing {field} in {log}");
        }
        assert!(!log.contains("SENTINEL_PRIVATE"));

        bytes.lock().unwrap().clear();
        let body = br#"{"method":"consent.answer","params":{"elicitationId":"el-123","choiceId":"SENTINEL_PRIVATE"}}"#;
        let result = handler.handle_stamped(&stamp, body).await;
        assert!(matches!(result, HandlerOutcome::ErrorWithDetail { .. }));
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("el-123"));
        assert!(!log.contains("SENTINEL_PRIVATE"));

        bytes.lock().unwrap().clear();
        let _ = refusal_outcome(
            &stamp,
            br#"{"method":"consent.get"}"#,
            Refusal::new("test_code", "SENTINEL_PRIVATE"),
        );
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(!log.contains("SENTINEL_PRIVATE"));

        bytes.lock().unwrap().clear();
        for (method, code) in [
            ("consent.watch_pending", "consent_unavailable"),
            ("presence.watch", "presence_read_not_allowed"),
        ] {
            let body = serde_json::to_vec(&json!({"method":method})).unwrap();
            let result = if method == "consent.watch_pending" {
                handler
                    .handle_watch_stamped(&stamp, &body, &UnusedSink)
                    .await
            } else {
                handler
                    .handle_presence_watch_stamped(&stamp, &body, &UnusedSink)
                    .await
            };
            assert!(
                matches!(result, HandlerOutcome::Error { code: ref actual, .. } | HandlerOutcome::ErrorWithDetail { code: ref actual, .. } if actual == code)
            );
            let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
            assert_eq!(log.lines().count(), 1, "{log}");
            assert!(log.contains(method) && log.contains(code), "{log}");
            bytes.lock().unwrap().clear();
        }

        let result = handler
            .handle_stamped(&stamp, br#"{"method":"health.check"}"#)
            .await;
        assert!(matches!(result, HandlerOutcome::Response(_)));
        assert!(bytes.lock().unwrap().is_empty());
    }

    #[test]
    fn card_copy_uses_fonso_not_agent() {
        use cingulate_decode::AccessRequest;
        use cingulate_store::AccessIdentity;
        use subc_protocol::scope::{FederatedAttributes, FederatedPeerClass, RemoteClaim};

        fn check(text: &str) {
            assert!(
                !text.split(|ch: char| !ch.is_alphanumeric()).any(|word| {
                    word.eq_ignore_ascii_case("agent") || word.eq_ignore_ascii_case("agents")
                }),
                "outdated card wording: {text}"
            );
        }

        let filing = ConsentRequest::decode(
            serde_json::from_str(include_str!(
                "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
            ))
            .unwrap(),
        )
        .unwrap();
        for claim in [
            Some(RemoteClaim::agent("Sage")),
            Some(RemoteClaim::worker(
                "example",
                "b".repeat(64),
                Some("Sage".into()),
            )),
            Some(RemoteClaim::worker("example", "b".repeat(64), None)),
            Some(RemoteClaim::flow(
                "Digest",
                3,
                "install-example",
                "c".repeat(64),
            )),
            Some(RemoteClaim::run("Sage")),
            None,
        ] {
            let facts = FederatedAttributes::new(
                FederatedPeerClass::Computer,
                "a".repeat(32),
                "example-pairing".into(),
                "Juniper".into(),
            )
            .with_remote_claim(claim);
            let mut request = filing.clone();
            request.prompt = "read your mail.".into();
            federated::prepare(&facts, &mut request).unwrap();
            check(&request.prompt);
            check(&request.facts[0].label);
            check(&request.facts[0].value);
            if matches!(facts.remote_claim, Some(RemoteClaim::Run { .. })) {
                check(
                    &request
                        .options
                        .iter()
                        .find(|o| o.effect == "grant")
                        .unwrap()
                        .label,
                );
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
        let (store, _) = ConsentStore::open(&descriptor, 1).unwrap();
        let head = ScopeIdentity {
            scope_ref: "sage-head".into(),
            scope_epoch: 1,
            agent_id: Some("Sage".into()),
        };
        for (call_key, kind, agent_id) in [
            ("head", "head", Some("Sage")),
            ("worker", "worker", None),
            ("quick", "head", None),
        ] {
            let identity = AccessIdentity {
                principal: "reserved:aft".into(),
                asker: ScopeIdentity {
                    scope_ref: call_key.into(),
                    scope_epoch: 2,
                    agent_id: agent_id.map(str::to_owned),
                },
                scope_owner: None,
                scope_kind: kind.into(),
                harness: "test".into(),
                head: (kind == "worker").then(|| head.clone()),
                project: None,
                worker_title: None,
            };
            let request = AccessRequest::decode(json!({
                "kind": "tool_permission", "call_key": call_key, "tool": "read",
                "operation": "read", "paths": ["/example"], "reason": "Read a file",
                "args_hash": "test", "pattern": "/example"
            }))
            .unwrap();
            let mut record = store
                .access_create(identity, request, None, Default::default(), 1)
                .unwrap()
                .record;
            if kind == "worker" {
                record.escalation_note = Some("Please decide".into());
            }
            let card = record.phone_wire(None, None, None);
            for key in ["title", "prompt"] {
                check(card[key].as_str().unwrap());
            }
            for fact in card["facts"].as_array().unwrap() {
                check(fact["label"].as_str().unwrap());
            }
            for option in card["options"].as_array().unwrap() {
                check(option["label"].as_str().unwrap());
            }
        }

        for name in REQUESTER_ADMISSIONS
            .iter()
            .filter_map(|row| requester_name(row.principal))
        {
            if !matches!(name, "Agent Coordination" | "Agent Foundational Toolkit") {
                check(name);
            }
        }
    }

    #[test]
    fn every_admitted_requester_has_its_phone_display_name() {
        let admissions: Vec<_> = REQUESTER_ADMISSIONS
            .iter()
            .map(|admission| {
                (
                    admission.principal,
                    requester_name(admission.principal),
                    admission.kinds.to_vec(),
                )
            })
            .collect();
        assert_eq!(
            admissions,
            [
                (
                    "reserved:callosum",
                    Some("CortexKit settings"),
                    vec!["config_plan", "consent"]
                ),
                (
                    "reserved:cerebellum",
                    Some("Browser and Computer Use"),
                    vec!["consent", "secret_use", "grant"]
                ),
                (
                    "reserved:claustrum",
                    Some("Credential Vault"),
                    vec![
                        "vault_access",
                        "vault_recovery_passkey",
                        "vault_recovery_transfer",
                        "grant",
                        "secret_use"
                    ]
                ),
                (
                    "reserved:plexus",
                    Some("Service Connections"),
                    vec!["consent", "grant"]
                ),
                ("reserved:broca", Some("Model Runner"), vec!["consent"]),
                (
                    "reserved:entorhinal",
                    Some("Fonsos and Projects"),
                    vec!["consent"]
                ),
                (
                    "reserved:colliculus",
                    Some("Voice and Media"),
                    vec!["consent"]
                ),
                (
                    "reserved:astrocyte",
                    Some("Spending Tracker"),
                    vec!["consent"]
                ),
                (
                    "reserved:engram",
                    Some("Backup and Restore"),
                    vec!["consent"]
                ),
                ("direct", None, vec!["consent"]),
                (
                    "reserved:basal",
                    Some("Automations"),
                    vec!["flow_decision", "flow_install", "package"]
                ),
                (
                    "reserved:prefrontal",
                    Some("Agent Coordination"),
                    vec!["flow_install", "package", "consent"]
                ),
                (
                    "reserved:aft",
                    Some("Agent Foundational Toolkit"),
                    vec![
                        "tool_permission",
                        "macos_permission",
                        "secret_use",
                        "consent",
                        "sandbox_escape",
                    ]
                ),
            ]
        );
        for admission in REQUESTER_ADMISSIONS {
            if admission.principal == "direct" {
                assert_eq!(requester_name(admission.principal), None);
                continue;
            }
            assert!(
                requester_name(admission.principal).is_some(),
                "admitted principal {} lacks a phone display name",
                admission.principal
            );
        }
        assert_eq!(requester_name("unexpected"), None);
    }

    #[test]
    fn generic_consent_requesters_match_the_contract_operation_list() {
        let contract = include_str!("../../../docs/contracts/consent-requester-v2.md");
        let paragraph = contract
            .split("\n\n")
            .find(|p| p.contains("may call `consent.request`"))
            .unwrap();
        let documented: Vec<_> = paragraph
            .split("may call")
            .next()
            .unwrap()
            .split('`')
            .filter(|name| name.starts_with("reserved:"))
            .collect();
        let implemented: Vec<_> = REQUESTER_ADMISSIONS
            .iter()
            .filter(|admission| {
                admission.kinds.contains(&"consent") && admission.principal != "direct"
            })
            .map(|admission| admission.principal)
            .collect();
        assert_eq!(
            documented,
            [
                "reserved:callosum",
                "reserved:cerebellum",
                "reserved:plexus",
                "reserved:broca",
                "reserved:entorhinal",
                "reserved:colliculus",
                "reserved:astrocyte",
                "reserved:engram",
                "reserved:prefrontal",
                "reserved:aft"
            ]
        );
        assert_eq!(implemented, documented);
        for name in implemented {
            // Generic requesters can also have dedicated statement-card kinds.
            let expected: &[&str] = if name == "reserved:callosum" {
                &["config_plan", "consent"]
            } else if name == "reserved:cerebellum" {
                &["consent", "secret_use", "grant"]
            } else if name == "reserved:plexus" {
                &["consent", "grant"]
            } else if name == "reserved:prefrontal" {
                &["flow_install", "package", "consent"]
            } else if name == "reserved:aft" {
                &[
                    "tool_permission",
                    "macos_permission",
                    "secret_use",
                    "consent",
                    "sandbox_escape",
                ]
            } else {
                &["consent"]
            };
            assert_eq!(
                Stamp {
                    principal: Some(name.into()),
                    ..Default::default()
                }
                .allowed_kind(),
                Some(expected)
            );
        }
    }

    fn bind(principal: &str, harness: &str) -> RouteBindRequest {
        RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(harness, "untrusted-session"),
        )
        .with_principal(Principal::Reserved {
            module_id: principal.into(),
        })
    }

    #[test]
    fn only_phone_routes_get_phone_authority() {
        let phone_harness = "fed-phone:0123456789abcdef0123456789abcdef";
        for harness in ["local-desktop", phone_harness, "fed-sim:ignored"] {
            let req = bind("unused", harness).with_principal(Principal::Direct);
            let stamp = Stamp::from_bind(&req);
            assert!(!stamp.operator_surface);
            assert!(operator(&stamp).is_err());
            assert!(!stamp.sim_surface);
            assert_eq!(stamp.answering_device(), None);
            assert_eq!(stamp.paired_phone_device(), None);
        }
        for req in [
            bind("plexus", phone_harness),
            bind("unused", phone_harness).with_principal(Principal::Unverified),
            {
                let mut req = bind("unused", phone_harness);
                req.principal = None;
                req
            },
            bind("callosum", "fed-sim:0123456789abcdef0123456789abcdef"),
        ] {
            let stamp = Stamp::from_bind(&req);
            assert!(!stamp.operator_surface);
            assert_eq!(
                stamp.sim_surface,
                stamp.label() == "reserved:callosum" && stamp.harness.starts_with("fed-sim:")
            );
        }
        let stamp = Stamp::from_bind(&bind("callosum", phone_harness));
        assert!(stamp.operator_surface);
        assert!(!stamp.sim_surface);
        assert_eq!(
            stamp.paired_phone_device(),
            Some("0123456789abcdef0123456789abcdef")
        );
    }

    #[tokio::test]
    async fn production_bind_uses_attested_scope_and_agent() {
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        let scope = serde_json::from_value(json!({
            "owner":{"kind":"reserved","module_id":"prefrontal"},
            "ref":"head:alf", "scope_epoch":7, "kind":"head",
            "attributes":{"agent_id":"agent-alf"}, "owner_authorized":true,
            "project_id":"pj-cingulate"
        }))
        .unwrap();
        let req = bind("plexus", "fed-mac:ignored").with_scope(scope);
        handler.on_bind(&req).await;
        let stamp = handler.inner.routes.lock().unwrap()[&req.handle].clone();
        assert_eq!(
            stamp.bind_session,
            json!([{"kind":"reserved","module_id":"prefrontal"}, "head:alf", 7]).to_string()
        );
        assert_eq!(stamp.carried_agent_id, "agent-alf");
        assert_eq!(
            stamp.scope.as_ref().unwrap().project_id.as_deref(),
            Some("pj-cingulate")
        );
        let mut changed = req.clone();
        changed.scope.as_mut().unwrap().scope_epoch += 1;
        assert_ne!(Stamp::from_bind(&changed).owner(), stamp.owner());
        changed = req.clone();
        changed.scope.as_mut().unwrap().scope_ref.push('x');
        assert_ne!(Stamp::from_bind(&changed).owner(), stamp.owner());
        changed = req.clone();
        changed.scope.as_mut().unwrap().owner = Principal::Direct;
        assert_ne!(Stamp::from_bind(&changed).owner(), stamp.owner());
        changed = req.clone();
        changed.identity = BindIdentity::new("other", "forged-session");
        assert_eq!(Stamp::from_bind(&changed).owner(), stamp.owner());
        handler.on_route_gone(&req.handle).await;
        assert!(!handler
            .inner
            .routes
            .lock()
            .unwrap()
            .contains_key(&req.handle));
    }

    #[tokio::test]
    async fn production_bind_without_scope_keeps_identity_empty() {
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        let req = bind("plexus", "fed-phone:0123456789abcdef0123456789abcdef");
        handler.on_bind(&req).await;
        let stamp = handler.inner.routes.lock().unwrap()[&req.handle].clone();
        assert!(stamp.bind_session.is_empty());
        assert!(stamp.carried_agent_id.is_empty());
    }

    macro_rules! phone_case {
        ($name:ident, $principal:expr, $harness:expr, $allowed:expr) => {
            #[tokio::test]
            async fn $name() {
                let handler = Handler::new(Options {
                    sweep_timer: false,
                    ..Options::default()
                });
                let req = bind($principal, $harness);
                handler.on_bind(&req).await;
                let stamp = handler.inner.routes.lock().unwrap()[&req.handle].clone();
                assert_eq!(stamp.operator_surface, $allowed);
                assert_eq!(operator(&stamp).is_ok(), $allowed);
                let dir = tempfile::tempdir().unwrap();
                let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
                handler.hello_ack(&ModuleHelloAckBody {
                    negotiated_ver: 1,
                    subc_ops: vec![],
                    subc_capabilities: vec![],
                    storage: Some(serde_json::to_value(descriptor).unwrap()),
                    machine_id: None,
                    resume_token: None,
                }).await;
                let request: Value = serde_json::from_str(include_str!("../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json")).unwrap();
                let requester = Stamp::from_principal(Some(&Principal::Direct));
                let reply = handler.dispatch(&requester, "consent.request", request).await.unwrap();
                let id = reply["elicitation_id"].as_str().unwrap();
                let answer = handler.dispatch(&stamp, "consent.answer", json!({"elicitationId":id,"choiceId":"allow_once"})).await;
                let list = handler.dispatch(&stamp, "consent.list_pending", json!({})).await;
                if $allowed {
                    assert_eq!(answer.unwrap()["ok"], true);
                    assert!(list.is_ok());
                } else {
                    assert_eq!(answer.unwrap_err().code, "elicitation_operator_required");
                    assert_eq!(list.unwrap_err().code, "elicitation_operator_required");
                }
                let record = handler.dispatch(&requester, "consent.get", json!({"elicitation_id":id})).await.unwrap();
                assert_eq!(record["state"], if $allowed { "answered" } else { "pending" });
            }
        };
    }
    phone_case!(
        phone_callosum_is_operator,
        "callosum",
        "fed-phone:0123456789abcdef0123456789abcdef",
        true
    );
    phone_case!(
        unknown_callosum_is_not_operator,
        "callosum",
        "fed-unknown:0123456789abcdef0123456789abcdef",
        false
    );
    phone_case!(
        sim_callosum_is_not_operator,
        "callosum",
        "fed-sim:0123456789abcdef0123456789abcdef",
        false
    );
    phone_case!(
        mac_callosum_is_not_operator,
        "callosum",
        "fed-mac:0123456789abcdef0123456789abcdef",
        false
    );
    phone_case!(
        computer_callosum_is_not_operator,
        "callosum",
        "fed-computer:0123456789abcdef0123456789abcdef",
        false
    );
    phone_case!(empty_harness_is_not_operator, "callosum", "", false);
    phone_case!(
        phone_other_principal_is_not_operator,
        "plexus",
        "fed-phone:0123456789abcdef0123456789abcdef",
        false
    );
    phone_case!(
        phone_literal_prefix_is_sufficient,
        "callosum",
        "fed-phone:",
        true
    );
    phone_case!(
        phone_prefix_is_case_sensitive,
        "callosum",
        "Fed-phone:0123456789abcdef0123456789abcdef",
        false
    );

    /// Callosum publishes the exact harness strings it stamps for each paired
    /// device class. Pinning them here means a change to Callosum's format turns
    /// this test red instead of silently locking approving clients out, or letting
    /// another device class answer cards.
    #[test]
    fn callosum_harness_vectors_mark_only_phone_and_app_as_operators() {
        use sha2::{Digest, Sha256};
        let bytes = include_bytes!("../../../test-vectors/device-class-harness/harness.jsonl");
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            "3a2eaf0cd47b051bd46f099beb6979d5b77f692193f187f312fecd26568160a4"
        );
        let mut operators = Vec::new();
        let mut rows = 0;
        for line in std::str::from_utf8(bytes).unwrap().lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            let harness = row["harness"].as_str().unwrap();
            rows += 1;
            if Stamp::from_bind(&bind("callosum", harness)).operator_surface {
                operators.push(row["class"].clone());
            }
            assert!(!Stamp::from_bind(&bind("plexus", harness)).operator_surface);
        }
        assert_eq!(rows, 5);
        assert_eq!(operators, vec![json!("phone"), json!("app")]);
    }

    #[test]
    fn absent_harness_is_rejected_by_sdk_identity_decoder() {
        assert!(serde_json::from_value::<BindIdentity>(
            json!({"project_root":"/scratch", "session":"s"})
        )
        .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_does_not_acquire_store_lock() {
        let dir = tempfile::tempdir().expect("scratch directory");
        let descriptor = storage_descriptor(None, dir.path().to_str().expect("scratch path"));
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        handler
            .hello_ack(&ModuleHelloAckBody {
                negotiated_ver: 1,
                subc_ops: vec![],
                subc_capabilities: vec![],
                storage: Some(serde_json::to_value(&descriptor).expect("descriptor")),
                machine_id: None,
                resume_token: None,
            })
            .await;
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
        let cingulate_store::StorageBackend::Sqlite { path } = descriptor.backend else {
            panic!("SQLite descriptor")
        };
        let blocker = rusqlite::Connection::open(path).expect("scratch store");
        blocker
            .execute_batch("BEGIN IMMEDIATE")
            .expect("hold writer lock");
        let request_handler = handler.clone();
        let request = tokio::spawn(async move {
            let body: Value = serde_json::from_str(include_str!(
                "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
            ))
            .expect("request fixture");
            request_handler
                .handle_stamped(
                    &Stamp {
                        principal: Some("direct".into()),
                        ..Stamp::default()
                    },
                    &serde_json::to_vec(&json!({"method":"consent.request","params":body}))
                        .expect("envelope"),
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while handler.inner.store.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("card op acquired store lock");
        assert!(!request.is_finished());
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            handler.handle_stamped(&Stamp::default(), br#"{"method":"health.check"}"#),
        )
        .await
        .expect("lock-free health");
        let HandlerOutcome::Response(bytes) = outcome else {
            panic!("health response required")
        };
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["result"]["status"], "ok");
        assert!(reply["result"].get("detail").is_none());
        let metrics = reply["result"]["metrics"].as_object().unwrap();
        assert_eq!(metrics.len(), 4, "connection plus three aggregate counters");
        for reader in cingulate_store::CARD_SETTLED_READERS {
            assert!(metrics.keys().all(|key| !key.contains(reader)));
        }
        assert!(metrics.values().all(|value| value.as_u64() == Some(0)));
        blocker
            .execute_batch("COMMIT")
            .expect("release writer lock");
        assert!(matches!(
            request.await.expect("request task"),
            HandlerOutcome::Response(_)
        ));
    }
}

#[cfg(test)]
mod module_page_tests {
    use super::*;

    /// Somebody who looks up who asked has to find the name from the card.
    #[test]
    fn the_module_page_uses_the_names_that_cards_show() {
        let page = include_str!("../../../docs/module/cingulate.md");
        for name in REQUESTER_ADMISSIONS
            .iter()
            .filter_map(|admission| requester_name(admission.principal))
        {
            assert!(page.contains(name), "{name} is not on the module page");
        }
    }
}

#[cfg(test)]
mod answering_device_tests {
    use super::*;

    #[test]
    fn fed_fingerprint_parser_matches_callosum_vectors() {
        let corpus = include_str!("../../../test-vectors/device-class-harness/harness.jsonl");
        for line in corpus.lines() {
            let vector: Value = serde_json::from_str(line).unwrap();
            let stamp = Stamp {
                principal: Some("reserved:callosum".into()),
                harness: vector["harness"].as_str().unwrap().into(),
                ..Stamp::default()
            };
            assert_eq!(
                stamp.answering_device().is_some(),
                !vector["class"].is_null()
            );
        }
        for harness in [
            "fed-phone:",
            "fed-phone:300C9c9603b92a4b39ed3958bf924011",
            "fed-phone:300c9c9603b92a4b39ed3958bf924011:extra",
            "fed-phone:gggggggggggggggggggggggggggggggg",
            "phone:300c9c9603b92a4b39ed3958bf924011",
        ] {
            let stamp = Stamp {
                principal: Some("reserved:callosum".into()),
                harness: harness.into(),
                ..Stamp::default()
            };
            assert_eq!(stamp.answering_device(), None, "{harness}");
        }
        let stamp = Stamp {
            principal: Some("reserved:occipital".into()),
            harness: "fed-phone:300c9c9603b92a4b39ed3958bf924011".into(),
            ..Stamp::default()
        };
        assert_eq!(stamp.answering_device(), None);
    }

    /// Answer audits retain the fingerprint under both the `computer` class and
    /// the older `mac` spelling across Callosum's rename; an unknown class still
    /// yields no device.
    #[test]
    fn the_computer_class_answers_under_both_spellings() {
        let fingerprint = "300c9c9603b92a4b39ed3958bf924011";
        for class in ["computer", "mac"] {
            let stamp = Stamp {
                principal: Some("reserved:callosum".into()),
                harness: format!("fed-{class}:{fingerprint}"),
                ..Stamp::default()
            };
            assert_eq!(stamp.answering_device(), Some(fingerprint), "{class}");
        }
        let stamp = Stamp {
            principal: Some("reserved:callosum".into()),
            harness: format!("fed-desktop:{fingerprint}"),
            ..Stamp::default()
        };
        assert_eq!(stamp.answering_device(), None);
    }
}
