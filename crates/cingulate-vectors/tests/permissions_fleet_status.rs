//! How long the Permissions page waits for Connected Devices to report what
//! the other computers did.

#[path = "support/permissions.rs"]
mod served_permissions;

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
use serde_json::{json, Value};
use served_permissions::{call, catalog_module, phone, row, DurableFixture, Provider, Runtime};
use tokio::time::Instant;

const MODULE: &str = "plexus";
const COMPUTER: &str = "0000000000000000000000000000000a";
/// Three batches of at most 64 records.
const ROWS: usize = 130;

enum Devices {
    Hang,
    FailAfter(usize),
}

struct Page {
    inner: Runtime,
    devices: Devices,
    status_calls: AtomicUsize,
}

#[async_trait]
impl PermissionsRuntime for Page {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.inner.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        if module != "callosum" {
            return self.inner.call(module, method, params).await;
        }
        if method != "callosum.fleet_record_status" {
            return Err(PermissionsCallError::Unreachable);
        }
        let earlier = self.status_calls.fetch_add(1, Ordering::SeqCst);
        match self.devices {
            Devices::Hang => std::future::pending().await,
            Devices::FailAfter(answers) if earlier >= answers => {
                Err(PermissionsCallError::Unreachable)
            }
            Devices::FailAfter(_) => {
                let records = params["records"].as_array().unwrap().iter();
                let known = records.map(|record| {
                    json!({"id":record["id"],"digest":record["digest"],"known":true,
                        "targets":[{"machine_id":COMPUTER,"state":"applied"}]})
                });
                Ok(json!({"records":known.collect::<Vec<_>>()}))
            }
        }
    }
}

/// Read a page of shared permissions. Returns how many rows lack their status,
/// how many batches were asked for and how long the page took.
async fn read_page(devices: Devices, devices_ready: bool) -> (usize, usize, Duration) {
    let rows: Vec<_> = (1..=ROWS)
        .map(|number| {
            let mut row = row(MODULE, &format!("shared-{number}"), "agent-alf");
            row["fleet"] = json!({"grant_id":format!("{number:032x}"),
                "record_digest":format!("{number:064x}"),
                "row_key":format!("computer|connection:n{number}|*"),"computers":[COMPUTER]});
            row
        })
        .collect();
    let mut connected_devices = catalog_module("callosum", None);
    connected_devices.ready = devices_ready;
    let page = Arc::new(Page {
        inner: Runtime::new(vec![Provider::new(MODULE, json!(rows)), connected_devices]),
        devices,
        status_calls: AtomicUsize::new(0),
    });
    let fixture = DurableFixture::open(page.clone(), false).await;
    let (operator, started) = (phone(), Instant::now());
    let reply = call(
        &fixture.handler,
        &operator,
        "permissions.list_all",
        json!({}),
    );
    let reply = reply.await.unwrap();
    let took = started.elapsed();
    let grants = reply["modules"][0]["grants"].as_array().unwrap();
    assert_eq!(grants.len(), ROWS);
    let unavailable = grants
        .iter()
        .filter(|row| row["fleet_status_unavailable"] == true)
        .count();
    (unavailable, page.status_calls.load(Ordering::SeqCst), took)
}

#[tokio::test(start_paused = true)]
async fn a_page_waits_once_when_connected_devices_hangs() {
    let (unavailable, calls, took) = read_page(Devices::Hang, true).await;
    assert_eq!((unavailable, calls), (ROWS, 1));
    assert!(took <= Duration::from_secs(6), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn the_first_failed_batch_ends_the_read_and_keeps_earlier_answers() {
    let (unavailable, calls, _) = read_page(Devices::FailAfter(1), true).await;
    assert_eq!((unavailable, calls), (ROWS - 64, 2));
}

#[tokio::test(start_paused = true)]
async fn connected_devices_is_not_asked_while_it_is_not_ready() {
    let (unavailable, calls, _) = read_page(Devices::FailAfter(usize::MAX), false).await;
    assert_eq!((unavailable, calls), (ROWS, 0));
    let (unavailable, calls, _) = read_page(Devices::FailAfter(usize::MAX), true).await;
    assert_eq!((unavailable, calls), (0, 3));
}
