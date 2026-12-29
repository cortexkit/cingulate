//! The count-up mark and the open notice that a restored data folder was noticed.
//!
//! These writes run in their own transactions without changing the card feed
//! positions: the ten-minute mark must not wake card watches.

use rusqlite::{params, Transaction, TransactionBehavior};

use crate::{ConsentStore, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WentBackMark {
    pub number: i64,
    pub marked_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WentBackNotice {
    pub to_ms: i64,
    pub noticed_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WentBackState {
    pub mark: Option<WentBackMark>,
    pub notice: Option<WentBackNotice>,
    /// Whether a mark file write has ever succeeded on this installation.
    pub file_written: bool,
}

impl ConsentStore {
    pub fn went_back_state(&self) -> Result<WentBackState> {
        self.read(|conn| {
            let (number, marked_at_ms, to_ms, noticed_at_ms, file_written): (
                Option<i64>,
                Option<i64>,
                Option<i64>,
                Option<i64>,
                bool,
            ) = conn.query_row(
                "SELECT number, marked_at_ms, to_ms, noticed_at_ms, file_written \
                 FROM went_back WHERE singleton=1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
            Ok(WentBackState {
                mark: match (number, marked_at_ms) {
                    (Some(number), Some(marked_at_ms)) => Some(WentBackMark {
                        number,
                        marked_at_ms,
                    }),
                    _ => None,
                },
                notice: match (to_ms, noticed_at_ms) {
                    (Some(to_ms), Some(noticed_at_ms)) => Some(WentBackNotice {
                        to_ms,
                        noticed_at_ms,
                    }),
                    _ => None,
                },
                file_written,
            })
        })
    }

    /// The open notice alone, for `permissions.list_all`.
    pub fn went_back_notice(&self) -> Result<Option<WentBackNotice>> {
        self.went_back_state().map(|state| state.notice)
    }

    /// Commit the mark, the open notice and the file flag together in one
    /// transaction. Returning means the database write has committed, so the
    /// caller can write the file next.
    pub fn write_went_back(
        &self,
        mark: WentBackMark,
        notice: Option<WentBackNotice>,
        file_written: bool,
    ) -> Result<()> {
        self.read(|conn| {
            let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE went_back \
                 SET number=?1, marked_at_ms=?2, to_ms=?3, noticed_at_ms=?4, file_written=?5 \
                 WHERE singleton=1",
                params![
                    mark.number,
                    mark.marked_at_ms,
                    notice.map(|n| n.to_ms),
                    notice.map(|n| n.noticed_at_ms),
                    file_written,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Record that a file write has succeeded. Only sets the flag, leaving the
    /// committed mark and open notice untouched.
    pub fn mark_went_back_file_written(&self) -> Result<()> {
        self.read(|conn| {
            conn.execute(
                "UPDATE went_back SET file_written=1 WHERE singleton=1 AND file_written=0",
                [],
            )?;
            Ok(())
        })
    }

    /// End the open notice only when it is the one `noticed_at_ms` names. An
    /// older or unknown number, or no open notice, changes nothing.
    pub fn mark_went_back_seen(&self, noticed_at_ms: i64) -> Result<()> {
        self.read(|conn| {
            conn.execute(
                "UPDATE went_back SET to_ms=NULL, noticed_at_ms=NULL \
                 WHERE singleton=1 AND noticed_at_ms=?1",
                [noticed_at_ms],
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{storage_descriptor, StorageBackend};

    fn open_scratch() -> (tempfile::TempDir, ConsentStore) {
        let dir = tempfile::tempdir().unwrap();
        let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
        let (store, _) = ConsentStore::open(&descriptor, 1_000).unwrap();
        (dir, store)
    }

    #[test]
    fn no_mark_until_the_first_mark_and_notice_clears_only_for_its_number() {
        let (_dir, store) = open_scratch();
        assert_eq!(
            store.went_back_state().unwrap(),
            WentBackState {
                mark: None,
                notice: None,
                file_written: false,
            }
        );

        // Seeing an unknown number while nothing is open leaves it closed.
        store.mark_went_back_seen(50).unwrap();
        assert_eq!(store.went_back_notice().unwrap(), None);

        store
            .write_went_back(
                WentBackMark {
                    number: 1,
                    marked_at_ms: 1_000,
                },
                Some(WentBackNotice {
                    to_ms: 900,
                    noticed_at_ms: 1_000,
                }),
                false,
            )
            .unwrap();
        // An older number and an unknown newer number both leave it open.
        store.mark_went_back_seen(999).unwrap();
        store.mark_went_back_seen(1_001).unwrap();
        assert_eq!(
            store.went_back_notice().unwrap(),
            Some(WentBackNotice {
                to_ms: 900,
                noticed_at_ms: 1_000,
            })
        );

        store.mark_went_back_seen(1_000).unwrap();
        assert_eq!(store.went_back_notice().unwrap(), None);
        assert_eq!(
            store.went_back_state().unwrap(),
            WentBackState {
                mark: Some(WentBackMark {
                    number: 1,
                    marked_at_ms: 1_000,
                }),
                notice: None,
                file_written: false,
            }
        );
    }

    #[test]
    fn file_written_flag_sticks_once_set_across_marks_and_seen() {
        let (_dir, store) = open_scratch();
        store
            .write_went_back(
                WentBackMark {
                    number: 1,
                    marked_at_ms: 100,
                },
                None,
                false,
            )
            .unwrap();
        assert!(!store.went_back_state().unwrap().file_written);

        store.mark_went_back_file_written().unwrap();
        let state = store.went_back_state().unwrap();
        assert!(state.file_written);
        assert_eq!(state.mark.unwrap().number, 1);

        // A later mark that still passes true keeps it, and seeing keeps it.
        store
            .write_went_back(
                WentBackMark {
                    number: 2,
                    marked_at_ms: 200,
                },
                Some(WentBackNotice {
                    to_ms: 100,
                    noticed_at_ms: 200,
                }),
                true,
            )
            .unwrap();
        store.mark_went_back_seen(200).unwrap();
        let state = store.went_back_state().unwrap();
        assert!(state.file_written);
        assert_eq!(state.mark.unwrap().number, 2);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn upgrade_from_44_creates_empty_mark_and_keeps_store_floor() {
        let dir = tempfile::tempdir().unwrap();
        let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
        {
            let (store, _) = ConsentStore::open(&descriptor, 1_000).unwrap();
            drop(store);
        }
        // Rebuild the database as migration 44 left it.
        {
            let StorageBackend::Sqlite { path } = &descriptor.backend else {
                unreachable!()
            };
            let conn = rusqlite::Connection::open(path).unwrap();
            conn.execute_batch(&crate::previous_transfer_schema::undo_recovery_transfer_sql())
                .unwrap();
            conn.execute_batch(
                "DROP TABLE went_back;
                 DELETE FROM cortexkit_schema_version WHERE namespace='cingulate' AND version=45;",
            )
            .unwrap();
        }
        let (store, _) = ConsentStore::open(&descriptor, 2_000).unwrap();
        assert_eq!(
            store.went_back_state().unwrap(),
            WentBackState {
                mark: None,
                notice: None,
                file_written: false,
            }
        );
        store
            .db
            .with_conn(|conn| {
                let step: u32 =
                    conn.query_row("SELECT step FROM store_floor", [], |row| row.get(0))?;
                assert_eq!(step, 44, "adding a table does not raise the store floor");
                assert!(crate::can_use_newer(conn, 44));
                Ok(())
            })
            .unwrap();
    }
}
