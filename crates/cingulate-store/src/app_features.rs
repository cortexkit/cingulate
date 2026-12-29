//! The card features that each of the person's apps named last.
use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::{ConsentStore, Result, RETENTION_MS};

/// Far above what any app names, so in practice nothing is cut. It keeps a broken
/// app from filling the store.
const MAX_FEATURES: usize = 64;
pub const MAX_FEATURE_CHARS: usize = 64;

/// Apps read the list of cards many times a minute. Within this time only a change
/// is written.
const REWRITE_MS: u64 = 3_600_000;
/// An app that wasn't seen for so long is forgotten.
pub const APP_SEEN_MS: i64 = 30 * RETENTION_MS;

/// The key of the app on this computer. Fingerprints are hexadecimal, so no paired
/// device can have it.
const THIS_COMPUTER: &str = "this_computer";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    /// Alfonso on this computer.
    Desktop,
    Phone,
    /// Alfonso on a paired computer.
    OtherComputer,
}

impl AppKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Phone => "phone",
            Self::OtherComputer => "other_computer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppFeatures {
    pub kind: AppKind,
    /// The fingerprint of a paired device; `None` for the app on this computer.
    pub device: Option<String>,
    production_phone: bool,
    features: BTreeSet<String>,
}

impl AppFeatures {
    /// The first 64 different names count. A longer name than allowed is left out
    /// and not shortened, because the short form could be the name of a feature that
    /// the app doesn't know.
    pub fn new<'a>(
        kind: AppKind,
        device: Option<&str>,
        named: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut features = BTreeSet::new();
        for name in named {
            if features.len() == MAX_FEATURES {
                break;
            }
            if name.chars().count() <= MAX_FEATURE_CHARS {
                features.insert(name.to_owned());
            }
        }
        Self {
            kind,
            device: device.map(str::to_owned),
            production_phone: false,
            features,
        }
    }

    /// Accept the build class only from a route that has already been stamped.
    pub fn with_phone_build(mut self, production: bool) -> Self {
        self.production_phone = self.kind == AppKind::Phone && production;
        self
    }

    pub fn matches_targets(&self, devices: &BTreeSet<&str>, local_desktop: bool) -> bool {
        match (self.kind, self.device.as_deref()) {
            (AppKind::Desktop, None) => local_desktop,
            (AppKind::Phone, Some(device)) => self.production_phone && devices.contains(device),
            _ => false,
        }
    }

    pub fn has(&self, feature: &str) -> bool {
        self.features.contains(feature)
    }
}

impl ConsentStore {
    /// Remember what an app has just named.
    pub fn keep_app_features(&self, app: &AppFeatures, now_ms: i64) -> Result<()> {
        let device = app.device.as_deref().unwrap_or(THIS_COMPUTER);
        let kind = app.kind.as_str();
        let features = serde_json::to_string(&app.features)?;
        let kept: Option<(String, String, i64, bool)> = self.read(|conn| {
            Ok(conn
                .query_row(
                    "SELECT kind,features_json,seen_at_ms,production_phone FROM app_features WHERE device=?1",
                    [device],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?)
        })?;
        // The time counts in both directions, because the clock can be set back.
        let known = kept.is_some_and(|(kept_kind, kept_features, at, production_phone)| {
            kept_kind == kind
                && kept_features == features
                && now_ms.abs_diff(at) <= REWRITE_MS
                && production_phone == app.production_phone
        });
        if known {
            return Ok(());
        }
        self.transaction(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO app_features(device,kind,features_json,seen_at_ms,production_phone) \
                 VALUES (?1,?2,?3,?4,?5)",
                params![device, kind, features, now_ms, app.production_phone],
            )?;
            Ok(())
        })
    }

    /// The apps that were seen in the last 30 days, the one seen last first.
    pub fn app_features(&self, now_ms: i64) -> Result<Vec<AppFeatures>> {
        self.read(|conn| {
            let mut query = conn.prepare(
                "SELECT device,kind,features_json,production_phone FROM app_features WHERE seen_at_ms>?1 \
                 ORDER BY seen_at_ms DESC,device",
            )?;
            let rows = query.query_map([now_ms.saturating_sub(APP_SEEN_MS)], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })?;
            rows.map(|row| {
                let (device, kind, features, production_phone) = row?;
                Ok(AppFeatures {
                    kind: serde_json::from_value(kind.into())?,
                    device: Some(device).filter(|device| device != THIS_COMPUTER),
                    production_phone,
                    features: serde_json::from_str(&features)?,
                })
            })
            .collect()
        })
    }
}

/// Whether the app on this computer named all these features when it last read the cards.
pub(crate) fn desktop_knows(conn: &Connection, features: &[&str]) -> Result<bool> {
    let named: Option<String> = conn
        .query_row(
            "SELECT features_json FROM app_features WHERE device=?1",
            [THIS_COMPUTER],
            |row| row.get(0),
        )
        .optional()?;
    let Some(named) = named else {
        return Ok(false);
    };
    let named: BTreeSet<String> = serde_json::from_str(&named)?;
    Ok(features.iter().all(|feature| named.contains(*feature)))
}

/// Runs in every sweep. The table has one row for each app, so it needs no index.
pub(crate) fn prune(conn: &Connection, now_ms: i64) -> Result<()> {
    conn.execute(
        "DELETE FROM app_features WHERE seen_at_ms<=?1",
        [now_ms.saturating_sub(APP_SEEN_MS)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{storage_descriptor, test_support::ScratchDir};

    const PHONE: &str = "11111111111111111111111111111111";
    const LAPTOP: &str = "22222222222222222222222222222222";
    const HOUR: i64 = 3_600_000;

    struct Scratch {
        store: ConsentStore,
        _dir: ScratchDir,
    }
    impl std::ops::Deref for Scratch {
        type Target = ConsentStore;
        fn deref(&self) -> &ConsentStore {
            &self.store
        }
    }

    fn open(name: &str) -> Scratch {
        let dir = ScratchDir::new(name);
        let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
        Scratch {
            store: ConsentStore::open(&descriptor, 1).unwrap().0,
            _dir: dir,
        }
    }

    fn phone(features: &[&str]) -> AppFeatures {
        AppFeatures::new(AppKind::Phone, Some(PHONE), features.iter().copied())
    }

    fn rows(store: &ConsentStore) -> i64 {
        store
            .read(|conn| {
                Ok(conn.query_row("SELECT count(*) FROM app_features", [], |row| row.get(0))?)
            })
            .unwrap()
    }

    #[test]
    fn only_a_change_or_a_new_hour_is_written() {
        let store = open("cingulate-app-features-writes");
        let writes = |app: &AppFeatures, now| {
            let before = store.write_count();
            store.keep_app_features(app, now).unwrap();
            store.write_count() != before
        };
        let at = 10 * HOUR;
        assert!(writes(&phone(&["a", "b"]), at));
        assert!(!writes(&phone(&["a", "b"]), at));
        // The same features in another order or twice are no change.
        assert!(!writes(&phone(&["b", "a", "b"]), at + HOUR));
        assert!(writes(&phone(&["a", "b"]), at + HOUR + 1));
        assert!(writes(&phone(&["a"]), at + HOUR + 2));
        assert!(!writes(&phone(&["a"]), at + HOUR + 3));
        assert!(writes(&phone(&[]), at + HOUR + 4));
        // After the clock was set back by more than an hour.
        assert!(writes(&phone(&[]), at));
        assert_eq!(rows(&store), 1);
        assert_eq!(store.app_features(at).unwrap(), [phone(&[])]);
    }

    #[test]
    fn each_app_has_its_own_row_and_the_one_seen_last_comes_first() {
        let store = open("cingulate-app-features-order");
        let desktop = AppFeatures::new(AppKind::Desktop, None, ["a"]);
        let laptop = AppFeatures::new(AppKind::OtherComputer, Some(LAPTOP), ["b"]);
        store.keep_app_features(&desktop, 1).unwrap();
        store.keep_app_features(&laptop, 2).unwrap();
        store.keep_app_features(&phone(&["c"]), 3).unwrap();
        let apps = [phone(&["c"]), laptop.clone(), desktop];
        assert_eq!(store.app_features(3).unwrap(), apps);

        let newer = AppFeatures::new(AppKind::Desktop, None, ["a", "d"]);
        store.keep_app_features(&newer, 4).unwrap();
        let apps = [newer, phone(&["c"]), laptop];
        assert_eq!(store.app_features(4).unwrap(), apps);
    }

    #[test]
    fn an_app_that_was_not_seen_for_30_days_is_left_out_and_deleted() {
        let store = open("cingulate-app-features-age");
        store.keep_app_features(&phone(&["a"]), 100).unwrap();
        let last = 100 + APP_SEEN_MS - 1;
        store.sweep(last).unwrap();
        assert_eq!(store.app_features(last).unwrap().len(), 1);
        // It's left out even before the next sweep deletes it.
        assert!(store.app_features(last + 1).unwrap().is_empty());
        assert_eq!(rows(&store), 1);
        store.sweep(last + 1).unwrap();
        assert_eq!(rows(&store), 0);
    }

    #[test]
    fn what_an_app_names_beyond_the_limits_is_cut() {
        let long = "ö".repeat(MAX_FEATURE_CHARS);
        let too_long = format!("{long}x");
        let numbered: Vec<_> = (0..70).map(|number| format!("feature-{number}")).collect();
        let mut named = vec![too_long.as_str(), long.as_str(), long.as_str()];
        named.extend(numbered.iter().map(String::as_str));
        let app = phone(&named);
        assert_eq!(app.features.len(), MAX_FEATURES);
        // The long name isn't counted, and neither is the one that came twice.
        assert!(app.has(&long) && app.has("feature-0") && app.has("feature-62"));
        assert!(!app.has("feature-63") && !app.has(&too_long));
        // Alone, so that the shortened form can't come from the other name.
        assert_eq!(phone(&[&too_long]), phone(&[]));

        let store = open("cingulate-app-features-limits");
        store.keep_app_features(&app, 1).unwrap();
        assert_eq!(store.app_features(1).unwrap(), [app]);
    }
}
