//! `consent.app_features`: whether the person's apps can show a card. An app hides
//! a card that needs a feature it doesn't know, so a module that files a newer kind
//! of card without asking first can wait for an answer to a card nobody sees.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use cingulate_decode::{lowercase_hex, Refusal};
use cingulate_store::{AppFeatures, AppKind, ConsentStore, MAX_FEATURE_CHARS};
use serde_json::{json, Value};

use crate::{invalid, Handler, Reply, Stamp};

pub(super) const QUERY: &str = "consent.app_features";
pub(super) const CAPABILITY: &str = "consent-app-features/v1";

const MAX_ASKED: usize = 32;

/// The latest features and time per device. `None` is the app on this computer.
pub(super) type Named = BTreeMap<Option<String>, (AppFeatures, i64)>;

impl Stamp {
    /// Which of the person's apps is calling: its kind and, if it's paired, the
    /// fingerprint of its device.
    fn app(&self) -> Option<(AppKind, Option<&str>)> {
        if self.is_alfonso_desktop() {
            return Some((AppKind::Desktop, None));
        }
        if let Some(device) = self.paired_phone_device() {
            return Some((AppKind::Phone, Some(device)));
        }
        let device = self.paired_app_device()?;
        Some((AppKind::OtherComputer, Some(device)))
    }
}

/// What the calling app names in a request for the open cards. `None` for every
/// other caller. An app that names nothing can show nothing new, and that counts.
pub(super) fn named(stamp: &Stamp, params: &Value) -> Option<AppFeatures> {
    let (kind, device) = stamp.app()?;
    let features = params.get("clientFeatures").and_then(Value::as_array);
    let features = features.into_iter().flatten().filter_map(Value::as_str);
    Some(AppFeatures::new(kind, device, features).with_phone_build(stamp.production_peer_build))
}

struct Targets<'a> {
    devices: BTreeSet<&'a str>,
    local_desktop: bool,
}

struct Asked<'a> {
    features: Vec<&'a str>,
    targets: Option<Targets<'a>>,
}

/// The features in the question of a module, optionally limited to named apps.
fn asked(params: &Value) -> Result<Asked<'_>, Refusal> {
    let refuse = |message: &str| invalid(message).reason("param_type");
    let members = params
        .as_object()
        .ok_or_else(|| refuse("params must be an object"))?;
    if members
        .keys()
        .any(|member| !matches!(member.as_str(), "features" | "devices" | "local_desktop"))
    {
        return Err(refuse(
            if members.contains_key("devices") || members.contains_key("local_desktop") {
                "consent.app_features takes only features, devices and local_desktop"
            } else {
                "consent.app_features takes only features"
            },
        ));
    }
    let names: Option<Vec<&str>> = members
        .get("features")
        .and_then(Value::as_array)
        .and_then(|names| names.iter().map(Value::as_str).collect());
    let features = names
        .filter(|names| {
            (1..=MAX_ASKED).contains(&names.len())
                && names.iter().collect::<BTreeSet<_>>().len() == names.len()
                && (names.iter())
                    .all(|name| (1..=MAX_FEATURE_CHARS).contains(&name.chars().count()))
        })
        .ok_or_else(|| {
            refuse("features must be 1 to 32 different strings of 1 to 64 characters each")
        })?;
    let phones = members.get("devices");
    let local = members.get("local_desktop");
    let targets = if phones.is_some() || local.is_some() {
        let local_desktop = match local {
            Some(value) => value
                .as_bool()
                .ok_or_else(|| refuse("local_desktop must be a boolean"))?,
            None => false,
        };
        let mut devices = BTreeSet::new();
        if let Some(phones) = phones {
            let invalid = || {
                refuse("devices must be 1 to 32 different 32-character lowercase hex fingerprints")
            };
            let phones = phones
                .as_array()
                .filter(|phones| (1..=MAX_ASKED).contains(&phones.len()))
                .ok_or_else(invalid)?;
            for value in phones {
                let device = value
                    .as_str()
                    .filter(|device| lowercase_hex(device, 32))
                    .ok_or_else(invalid)?;
                if !devices.insert(device) {
                    return Err(invalid());
                }
            }
        }
        Some(Targets {
            devices,
            local_desktop,
        })
    } else {
        None
    };
    Ok(Asked { features, targets })
}

impl Handler {
    /// Remember what an app has just named. Its own request neither waits for this
    /// nor fails with it.
    pub(super) fn remember_app(&self, app: AppFeatures) {
        let now_ms = self.inner.options.clock.now_ms();
        self.named_features()
            .insert(app.device.clone(), (app, now_ms));
        // Weak, so that a task that hasn't run yet can't keep the store of a handler
        // that is gone from being opened by the next one.
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let Some(inner) = weak.upgrade() else { return };
            let handler = Handler { inner };
            let written = handler
                .with_store(|store| handler.write_named_features(store))
                .await;
            if written.is_err() {
                // The next tick finds out whether the store still fails, and the
                // health report says so then. The next write retries these features.
                handler.store_health().suspect();
            }
        });
    }

    fn named_features(&self) -> std::sync::MutexGuard<'_, Named> {
        self.inner
            .named_features
            .lock()
            .expect("named features lock")
    }

    /// Writers take turns under the store lock. Apps can still name newer
    /// features while a write is in progress, so never overwrite those on failure.
    fn write_named_features(&self, store: &ConsentStore) -> Result<(), cingulate_store::Error> {
        let mut pending = std::mem::take(&mut *self.named_features());
        while let Some((_, (app, at))) = pending.first_key_value() {
            if let Err(error) = store.keep_app_features(app, *at) {
                let mut newer = self.named_features();
                for (device, observation) in pending {
                    newer.entry(device).or_insert(observation);
                }
                return Err(error);
            }
            pending.pop_first();
        }
        Ok(())
    }

    pub(super) async fn app_features(&self, params: &Value) -> Reply {
        let Asked { features, targets } = asked(params)?;
        let now_ms = self.inner.options.clock.now_ms();
        let mut apps = self
            .with_store(|store| {
                // A stale list could tell a module to file a card an app can't
                // show. On error the module knows to use the older kind instead.
                if let Err(error) = self.write_named_features(store) {
                    tracing::warn!(%error, "could not write what an app can show");
                    return Err(error);
                }
                store.app_features(now_ms)
            })
            .await?;

        if let Some(targets) = targets {
            apps.retain(|app| app.matches_targets(&targets.devices, targets.local_desktop));
        }
        let devices: BTreeSet<_> = apps.iter().filter_map(|app| app.device.clone()).collect();
        let paired = if devices.is_empty() {
            None
        } else {
            self.ask_device_names(&devices).await
        };
        // Without an answer nobody knows which devices are still paired. All stay then: a
        // module that waits too long with its newer card is better than one that files it
        // for nobody.
        if let Some(paired) = &paired {
            apps.retain(|app| {
                let device = app.device.as_ref();
                device.is_none_or(|device| paired.contains_key(device))
            });
        }
        let name_of = |app: &AppFeatures| {
            let named = paired.as_ref()?.get(app.device.as_ref()?)?.as_ref()?;
            Some(named.name.clone())
        };
        let apps: Vec<_> = apps
            .iter()
            .map(|app| {
                let lacks: Vec<_> = features.iter().filter(|name| !app.has(name)).collect();
                let mut shown = json!({"kind": app.kind, "lacks": lacks});
                // Only for the device that the person has to do something about.
                if let Some(name) = name_of(app).filter(|_| !lacks.is_empty()) {
                    shown["name"] = json!(name);
                }
                shown
            })
            .collect();
        Ok(json!({ "apps": apps }))
    }
}
