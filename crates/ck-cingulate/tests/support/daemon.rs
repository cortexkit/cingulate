//! Loopback daemon helpers. Each test program supplies its own operation deadline.
use super::DEADLINE;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use subc_client_rs::{
    CallError, CallOptions, ConsumerIdentity, ConsumerOptions, RouteHandle, SubcConsumer,
};
use subc_daemon::ServerAuth;
use subc_protocol::{Flags, Frame, FrameType, Priority, RouteTarget, PROTOCOL_VERSION};
use subc_transport::{
    authenticate_client,
    connection_file::{self, ConnectionInfo, Endpoint},
    read_frame, write_frame,
};
use tokio::{net::TcpStream, task::JoinHandle};

pub struct Task(pub JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("operation exceeded deadline")
}

pub fn call_options(module_id: Option<&str>) -> CallOptions {
    CallOptions {
        timeout: DEADLINE,
        route_retry_deadline: DEADLINE,
        consumer_identity: module_id.map(|id| ConsumerIdentity {
            module_id: id.into(),
            launch_nonce: format!("test-launch-{id}"),
        }),
        ..CallOptions::default()
    }
}

pub fn target() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: "cingulate".into(),
    }
}

pub async fn control(
    stream: &mut TcpStream,
    ty: FrameType,
    corr: u64,
    body: impl serde::Serialize,
) -> Frame {
    let frame = Frame::build(
        ty,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    bounded(async {
        write_frame(stream, &frame).await.unwrap();
        loop {
            let reply = read_frame(stream)
                .await
                .unwrap()
                .expect("owner connection ended");
            if reply.header.corr == corr {
                return reply;
            }
        }
    })
    .await
}

pub fn publish(root: &Path, address: SocketAddr) -> (PathBuf, ServerAuth) {
    let connection_path = root.join("runtime/subc.connection");
    let info = ConnectionInfo {
        schema: 1,
        wire_version: Some(PROTOCOL_VERSION),
        endpoints: vec![Endpoint {
            host: address.ip().to_string(),
            port: address.port(),
        }],
        key: connection_file::generate_key().unwrap(),
        daemon_id: connection_file::generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "0.39.0".into(),
    };
    connection_file::write_atomic(&connection_path, &info).unwrap();
    let auth = ServerAuth::new(info.key, info.daemon_id, info.daemon_ver);
    (connection_path, auth)
}

pub async fn connect_owner(path: &Path, address: SocketAddr) -> TcpStream {
    let published = connection_file::read_for_client(path).unwrap();
    assert_eq!(published.pid, std::process::id());
    let mut owner = bounded(TcpStream::connect(address)).await.unwrap();
    authenticate_client(&mut owner, &published, DEADLINE)
        .await
        .unwrap();
    owner
}

pub async fn consumer(path: &Path) -> SubcConsumer {
    bounded(SubcConsumer::connect(
        path,
        ConsumerOptions {
            handshake_timeout: DEADLINE,
            call_timeout: DEADLINE,
            ..ConsumerOptions::default()
        },
    ))
    .await
    .unwrap()
}

pub async fn request(
    consumer: &SubcConsumer,
    route: &RouteHandle,
    method: &str,
    params: Value,
) -> Result<Value, CallError> {
    bounded(consumer.request(
        route,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
        call_options(None),
    ))
    .await
    .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap()["result"].clone())
}
