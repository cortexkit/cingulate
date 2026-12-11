use std::time::Duration;

use serde_json::json;

use crate::Handler;

const WORKER_DESCRIBE_TIMEOUT: Duration = Duration::from_secs(2);

impl Handler {
    pub(super) async fn worker_title(&self, scope_ref: &str) -> Option<String> {
        let runtime = self.permissions_runtime();
        let reply = tokio::time::timeout(
            WORKER_DESCRIBE_TIMEOUT,
            runtime.call(
                "prefrontal",
                "worker.describe",
                json!({"scope_ref": scope_ref}),
            ),
        )
        .await
        .ok()?
        .ok()?;
        if reply.get("ended").is_some_and(|ended| ended != false)
            || reply.get("code").is_some()
            || reply.get("error").is_some()
        {
            return None;
        }
        // The reply supplies display text only. The head and ownership stay stamped.
        cingulate_decode::bound_worker_title(reply.get("title")?.as_str()?)
    }
}
