//! `restore.here`: what a restore from a backup would find on this computer. `ck` asks it
//! before it asks the person. The program answers the same with `restore --here` while
//! the module is stopped.
use cortexkit_restore::{
    answer::{codes, HereNow},
    run::HereReply,
};
use serde_json::Value;

use crate::{invalid, Handler, Reply, Stamp};

pub(super) const QUERY: &str = HereReply::METHOD;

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
        let reply = match self.with_store(|store| store.kept_answers()).await {
            Ok(count) => HereReply::rows(vec![HereNow::counted("answers", count)]),
            Err(_) if self.store_health().is_damaged() => {
                HereReply::rows(vec![HereNow::unreadable_store()])
            }
            Err(_) => HereReply::refused(codes::HERE_UNREADABLE, Default::default()),
        };
        Ok(serde_json::to_value(reply).expect("fixed restore.here reply forms"))
    }
}
