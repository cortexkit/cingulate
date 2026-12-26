//! The last names of paired devices and of computers, kept for the history of answers.
//! A computer stands under its machine id, its fingerprint or both, as the entries name it.
use std::collections::BTreeMap;

use rusqlite::{params, OptionalExtension};

use crate::{ConsentStore, Result, RETENTION_MS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceName {
    pub name: String,
    pub class: Option<String>,
}

impl ConsentStore {
    /// Keep what Connected Devices just said. Every page of the history brings
    /// the same names again, so an unchanged one is written once a day at most.
    pub fn keep_device_names(
        &self,
        seen: &BTreeMap<String, DeviceName>,
        now_ms: i64,
    ) -> Result<()> {
        let known = self.device_names(seen.keys().map(String::as_str))?;
        let news: Vec<_> = seen
            .iter()
            .filter(|(fingerprint, device)| {
                known.get(*fingerprint).is_none_or(|(known, at)| {
                    known != *device || now_ms.saturating_sub(*at) >= RETENTION_MS
                })
            })
            .collect();
        if news.is_empty() {
            return Ok(());
        }
        self.transaction(|tx| {
            for (fingerprint, device) in news {
                tx.execute(
                    "INSERT OR REPLACE INTO device_names(fingerprint,name,class,seen_at_ms) \
                     VALUES (?1,?2,?3,?4)",
                    params![fingerprint, device.name, device.class, now_ms],
                )?;
            }
            Ok(())
        })
    }

    /// The kept names of these devices, and when each was last seen.
    pub fn device_names<'a>(
        &self,
        fingerprints: impl IntoIterator<Item = &'a str>,
    ) -> Result<BTreeMap<String, (DeviceName, i64)>> {
        self.read(|conn| {
            let mut query = conn
                .prepare("SELECT name,class,seen_at_ms FROM device_names WHERE fingerprint=?1")?;
            let mut names = BTreeMap::new();
            for fingerprint in fingerprints {
                let kept = query
                    .query_row([fingerprint], |row| {
                        let name = row.get(0)?;
                        let class = row.get(1)?;
                        Ok((DeviceName { name, class }, row.get(2)?))
                    })
                    .optional()?;
                names.extend(kept.map(|kept| (fingerprint.to_owned(), kept)));
            }
            Ok(names)
        })
    }
}
