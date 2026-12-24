//! Alone in its program: tests that run beside it would reach the same log
//! statements without a subscriber, and `tracing` can then skip them here as well.

use std::sync::{Arc, Mutex};

use ck_cingulate::{Handler, Options};
use serde_json::json;
use subc_client_rs::{
    config::{ConfigError, ConfigStatus, ConfigView, Layer},
    ModuleHandler,
};
use subc_protocol::{session::HealthStatus, ModuleHelloAckBody};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn lines(&self, text: &str) -> usize {
        let log = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        log.lines().filter(|line| line.contains(text)).count()
    }
}

#[tokio::test]
async fn health_and_one_log_line_per_outage_say_that_the_settings_cannot_be_read() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let descriptor = cingulate_store::storage_descriptor(None, dir.path().to_str().unwrap());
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
            machine_id: None,
            resume_token: None,
        })
        .await;
    // Not yet read isn't an outage.
    assert_eq!(handler.health_report().status, HealthStatus::Ok);
    for outage in 1..=2 {
        for _ in 0..3 {
            handler.on_config_error(ConfigError::Timeout).await;
        }
        assert_eq!(log.lines("settings can't be read"), outage);
        let health = handler.health_report();
        assert_eq!(health.status, HealthStatus::Degraded);
        assert_eq!(health.detail.as_deref(), Some("settings not read: timeout"));
        assert!(health
            .summary
            .unwrap()
            .starts_with("Approvals can't read its settings, so everyday approvals ask"));

        let sources = [("/card_check".to_owned(), Layer::User)].into();
        let effective = json!({"card_check": "tap"});
        let view = ConfigView::new(1, effective, sources, vec![], ConfigStatus::Active);
        handler.config_apply(view).await.unwrap();
        assert_eq!(log.lines("settings can be read again"), outage);
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
    }
}
