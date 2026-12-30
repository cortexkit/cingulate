//! How Approvals answers the service's notice before a restart.
//!
//! The service of the other tests here never restarts a module, so this file plays its
//! side of the connection.
use super::*;
use ck_cingulate::NoticeResult;
use subc_protocol::{Flags, Frame, ModuleHelloAckBody, Priority};
use subc_transport::{authenticate_server, connection_file, read_frame, write_frame};
use tokio::{net::tcp::OwnedWriteHalf, sync::mpsc};

const CHANNEL: u16 = 1;
const EPOCH: u32 = 1;

struct PlayedService {
    writer: OwnedWriteHalf,
    frames: mpsc::UnboundedReceiver<Frame>,
    handler: Handler,
    _tasks: [Task; 2],
    _scratch: ScratchDir,
}

/// Only the way back to the service, because nothing else is played here.
struct OnlyReady(DaemonAccessRuntime);

#[async_trait]
impl AccessRuntime for OnlyReady {
    async fn describe(&self, _: &ScopeIdentity) -> Result<ScopeLife, String> {
        Err("not played".into())
    }
    async fn notice(&self, _: Value) -> NoticeResult {
        NoticeResult::Transport("not played".into())
    }
    async fn ready_to_stop(&self) -> Result<(), String> {
        self.0.ready_to_stop().await
    }
}

impl PlayedService {
    async fn start() -> Self {
        let scratch = ScratchDir::new("cingulate-restart");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (path, _) = daemon::publish(scratch.path(), listener.local_addr().unwrap());
        let data = scratch.path().join("data");
        let handler = Handler::new(Options {
            data_home: data.to_str().unwrap().into(),
            sweep_timer: false,
            ..Options::default()
        });
        let storage = cingulate_store::storage_descriptor(None, data.to_str().unwrap());
        let accepting = async {
            let info = connection_file::read_for_client(&path).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            authenticate_server(
                &mut stream,
                &info.key,
                &info.daemon_id,
                &info.daemon_ver,
                DEADLINE,
            )
            .await
            .unwrap();
            let hello = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(hello.header.ty, FrameType::Hello);
            let hello_body: Value = serde_json::from_slice(&hello.body).unwrap();
            // Without this declaration the service never waits for the ready-to-stop signal.
            let provides = &hello_body["manifest"]["capabilities"]["provides"];
            assert!(provides
                .as_array()
                .unwrap()
                .contains(&json!("accepting-drain/v1")));
            let ack = ModuleHelloAckBody {
                negotiated_ver: PROTOCOL_VERSION,
                subc_ops: vec![],
                subc_capabilities: vec!["accepting-drain/v1".into()],
                storage: Some(serde_json::to_value(&storage).unwrap()),
                machine_id: None,
                resume_token: None,
            };
            let ack = serde_json::to_value(ack).unwrap();
            let ack = frame(FrameType::HelloAck, 0, 0, hello.header.corr, &ack);
            write_frame(&mut stream, &ack).await.unwrap();
            stream
        };
        let (stream, served) = bounded(async {
            tokio::join!(
                accepting,
                serve_with_handle(&path, ck_cingulate::manifest(), handler.clone())
            )
        })
        .await;
        let (module, serve) = served.unwrap();
        handler.set_access_runtime(Arc::new(OnlyReady(DaemonAccessRuntime::new(module))));
        let serving = Task(tokio::spawn(async move {
            let _ = serve.await;
        }));
        let (mut reader, writer) = stream.into_split();
        let (sender, frames) = mpsc::unbounded_channel();
        let reading = Task(tokio::spawn(async move {
            while let Ok(Some(frame)) = read_frame(&mut reader).await {
                if sender.send(frame).is_err() {
                    return;
                }
            }
        }));
        Self {
            writer,
            frames,
            handler,
            _tasks: [serving, reading],
            _scratch: scratch,
        }
    }

    async fn send(&mut self, ty: FrameType, channel: u16, corr: u64, body: &Value) {
        let epoch = if channel == 0 { 0 } else { EPOCH };
        let frame = frame(ty, channel, epoch, corr, body);
        bounded(write_frame(&mut self.writer, &frame))
            .await
            .unwrap();
    }

    /// The next frame that fits. The module's other questions stay without an answer.
    async fn next(&mut self, fits: impl Fn(&Frame, &Value) -> bool) -> (Frame, Value) {
        loop {
            let frame = self.frames.recv().await.expect("the module hung up");
            let body = serde_json::from_slice(&frame.body).unwrap_or_default();
            if fits(&frame, &body) {
                return (frame, body);
            }
        }
    }

    async fn reply(&mut self, channel: u16, corr: u64) -> Value {
        let (frame, body) = bounded(self.next(|frame, _| {
            let header = &frame.header;
            let answers = matches!(header.ty, FrameType::Response | FrameType::Error);
            answers && header.channel == channel && header.corr == corr
        }))
        .await;
        assert_eq!(frame.header.ty, FrameType::Response, "{body}");
        body
    }

    async fn bind(&mut self, principal: Principal, harness: &str) {
        let bind = json!({
            "op": "route.bind", "route_channel": CHANNEL, "epoch": EPOCH, "target": target(),
            "identity": BindIdentity::new(harness, format!("untrusted-{harness}")),
            "principal": principal,
        });
        self.send(FrameType::Request, 0, 1, &bind).await;
        self.reply(0, 1).await;
    }

    async fn announce_restart(&mut self) {
        let notice = json!({"op": "module.draining", "reason": "restart",
            "deadline_ms": 4_102_444_800_000_u64, "accepting": true});
        self.send(FrameType::Push, 0, 0, &notice).await;
    }

    async fn ready_signal(&mut self) -> Frame {
        self.next(|frame, body| {
            frame.header.ty == FrameType::Request && body["op"] == "module.drain_ready"
        })
        .await
        .0
    }

    async fn takes_the_ready_signal(&mut self) {
        let signal = bounded(self.ready_signal()).await;
        assert_eq!(signal.header.channel, 0);
        let taken = json!({"op": "module.drain_ready"});
        self.send(FrameType::Response, 0, signal.header.corr, &taken)
            .await;
    }
}

fn frame(ty: FrameType, channel: u16, epoch: u32, corr: u64, body: &Value) -> Frame {
    let flags = Flags::new(false, Priority::Passive, false);
    let body = serde_json::to_vec(body).unwrap();
    Frame::build(ty, flags, channel, epoch, corr, body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_card_doesnt_hold_up_a_restart() {
    let mut service = PlayedService::start().await;
    service.bind(Principal::Direct, "local").await;
    let filing = json!({"method": "consent.request", "params": card()});
    service.send(FrameType::Request, CHANNEL, 2, &filing).await;
    let id = service.reply(CHANNEL, 2).await["result"]["elicitation_id"].clone();
    let wait = json!({"method": "consent.await",
        "params": {"elicitation_id": id, "timeout_ms": 120000}});
    service.send(FrameType::Request, CHANNEL, 3, &wait).await;
    // The wait is open once a call sent after it has its reply.
    let get = json!({"method": "consent.get", "params": {"elicitation_id": id}});
    service.send(FrameType::Request, CHANNEL, 4, &get).await;
    assert_eq!(
        service.reply(CHANNEL, 4).await["result"]["state"],
        "pending"
    );

    service.announce_restart().await;
    service.takes_the_ready_signal().await;
}

/// Holds a read of the Permissions page until the test lets it go.
#[derive(Default)]
struct SlowModules {
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl PermissionsRuntime for SlowModules {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.entered.notify_one();
        self.release.notified().await;
        Err("not played".into())
    }
    async fn call(&self, _: &str, _: &str, _: Value) -> Result<Value, PermissionsCallError> {
        unreachable!("there is no module in this test")
    }
}

/// After the ready-to-stop signal, Approvals can't reach another module any more. So a
/// permission that is just being removed there has to be done first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_to_another_module_ends_before_the_restart() {
    let mut service = PlayedService::start().await;
    let modules = Arc::new(SlowModules::default());
    service.handler.set_permissions_runtime(modules.clone());
    service
        .bind(principal("callosum"), "fed-phone:device")
        .await;
    let read = json!({"method": "permissions.list_all", "params": {}});
    service.send(FrameType::Request, CHANNEL, 2, &read).await;
    bounded(modules.entered.notified()).await;

    service.announce_restart().await;
    let early = tokio::time::timeout(Duration::from_millis(500), service.ready_signal()).await;
    assert!(early.is_err(), "the restart would cut off an open call");
    modules.release.notify_one();
    service.takes_the_ready_signal().await;
}
