//! `restore.here`: what a restore from a backup would find on this computer. `ck` asks it
//! before it asks the person. The program answers the same with `restore --here` while
//! the module is stopped.
use serde_json::{json, Value};

use crate::{invalid, Handler, Reply, Stamp};

pub(super) const QUERY: &str = "restore.here";

impl Handler {
    pub(super) async fn restore_here(&self, stamp: &Stamp, params: &Value) -> Reply {
        if stamp.label() != "direct" || stamp.scope.is_some() {
            return Err(stamp.refuse());
        }
        if params.as_object().is_none_or(|members| !members.is_empty()) {
            return Err(invalid("restore.here takes no params").reason("param_type"));
        }
        // A restore only adds to the answers here, so there's nothing to name. But it
        // takes the place of a store that can't be read, and the person agrees to that.
        Ok(match self.with_store(|store| store.kept_answers()).await {
            Ok(count) => json!({"here_now": [{"what": "answers", "count": count}]}),
            Err(_) if self.store_health().is_damaged() => {
                json!({"here_now": [{"what": "unreadable"}]})
            }
            Err(_) => {
                json!({"here_now": [], "refused": {"code": "here_unreadable", "values": {}}})
            }
        })
    }
}
