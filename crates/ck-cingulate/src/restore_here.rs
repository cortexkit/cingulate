//! `restore.here`: what a restore from a backup would find on this computer. `ck` asks it
//! before it asks the person. The program answers the same with `restore --here` while
//! the module is stopped.
use cortexkit_restore::{
    answer::{codes, HereNow},
    run::HereReply,
};
use serde_json::{json, Value};
use tokio::time::{sleep, Duration, Instant};

use crate::{invalid, Handler, Reply, Stamp};

pub(super) const QUERY: &str = HereReply::METHOD;
/// `ck` can ask right after the start, before the store is open, or while its own
/// `restore --here` still holds it for a moment.
const WAIT_FOR_STORE: Duration = Duration::from_secs(5);

impl Handler {
    pub(super) async fn restore_here(&self, stamp: &Stamp, params: &Value) -> Reply {
        if stamp.label() != "direct" || stamp.scope.is_some() {
            return Err(stamp.refuse());
        }
        if params.as_object().is_none_or(|members| !members.is_empty()) {
            return Err(invalid("restore.here takes no params").reason("param_type"));
        }
        let end = Instant::now() + WAIT_FOR_STORE;
        while self.store_health().may_still_open() && Instant::now() < end {
            sleep(Duration::from_millis(50)).await;
        }
        // A restore only adds to the answers here, so there's nothing to name. But it
        // takes the place of a store that can't be read, and the person agrees to that.
        let reply = match self.with_store(|store| store.kept_answers()).await {
            Ok(count) => HereReply::rows(vec![HereNow::counted("answers", count)]),
            Err(_) if self.store_health().is_damaged() => {
                HereReply::rows(vec![HereNow::unreadable_store()])
            }
            Err(_) => {
                let mut reply = HereReply::refused(codes::HERE_UNREADABLE, Default::default());
                // The first cause says that nothing can be approved, which isn't the
                // question here. The others say what's wrong with the store.
                let why = crate::causes::store(self.store_health().cause()).into_vec();
                reply.extra.insert("causes".into(), json!(why.get(1..)));
                reply
            }
        };
        Ok(serde_json::to_value(reply).expect("fixed restore.here reply forms"))
    }
}
