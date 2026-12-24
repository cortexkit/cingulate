#![forbid(unsafe_code)]

use std::{
    ffi::OsStr,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use cortexkit_log::{parse_line, ParsedLevel};
use serde_json::{json, Value};
use subc_client_rs::{
    CallError, CallOptions, ConsumerIdentity, ConsumerOptions, RouteHandle, SubcConsumer,
};
use subc_daemon::{
    handle_connection, ControlHandler, Registry, Router, ServerAuth, SupervisorHandle,
};
use subc_protocol::{
    manifest::ModuleManifest, BindIdentity, Flags, Frame, FrameType, ModuleHelloBody, Priority,
    RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{
    authenticate_client,
    connection_file::{self, ConnectionInfo, Endpoint},
    read_frame, write_frame,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

const DEADLINE: Duration = Duration::from_secs(15);
const STARTUP_BUDGET: Duration = Duration::from_secs(30);
const OWNER: &str = "prefrontal";

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("operation exceeded deadline")
}

fn call_options(module_id: Option<&str>) -> CallOptions {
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

fn target() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: "cingulate".into(),
    }
}

async fn control(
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

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// In-process daemon over authenticated loopback TCP, like tests/live_daemon.rs.
// The module under test runs as a separate child process started with --subc,
// SUBC_MODULE_ID and SUBC_LAUNCH_NONCE.
struct TestDaemon {
    connection_path: PathBuf,
    tasks: Vec<Task>,
    consumer: SubcConsumer,
    _owner: TcpStream,
}

impl TestDaemon {
    async fn start(scratch_root: &Path, module_nonce: &str) -> Self {
        let connection_path = scratch_root.join("runtime/subc.connection");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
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
        let published = connection_file::read_for_client(&connection_path).unwrap();

        let supervisor = SupervisorHandle::new();
        for id in [OWNER, "cingulate"] {
            supervisor.set_spawn_nonce(id, format!("test-launch-{id}"));
        }
        supervisor.set_reserved_nonce(OWNER, format!("test-launch-{OWNER}"));
        supervisor.set_spawn_nonce("cingulate", module_nonce.to_owned());
        supervisor.set_reserved_nonce("cingulate", module_nonce.to_owned());

        let control_handler = Arc::new(
            ControlHandler::new(Arc::new(Registry::default()))
                .with_scope_authority_owners(vec!["prefrontal-core".into(), "prefrontal".into()])
                .with_supervisor(supervisor),
        );
        let router = Arc::new(Router::with_control_handler(control_handler));
        let auth = ServerAuth::new(info.key.clone(), info.daemon_id, info.daemon_ver.clone());
        let tasks = vec![Task(tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.unwrap();
                        connections.spawn(handle_connection(stream, router.clone(), auth.clone()));
                    }
                    Some(result) = connections.join_next() => {
                        // Windows resets the connection of a killed program,
                        // where other systems report its end.
                        if let Err(error) = result.unwrap() {
                            let text = format!("{error:?}");
                            assert!(text.contains("ConnectionReset"), "{text}");
                        }
                    }
                }
            }
        }))];

        let mut owner = bounded(TcpStream::connect(address)).await.unwrap();
        authenticate_client(&mut owner, &published, DEADLINE)
            .await
            .unwrap();
        let ack = control(
            &mut owner,
            FrameType::Hello,
            1,
            ModuleHelloBody {
                manifest: ModuleManifest::builder(OWNER, "0.1.0").build(),
                protocol_ver: PROTOCOL_VERSION,
                control_ops: None,
                launch_nonce: Some(format!("test-launch-{OWNER}")),
                module_capabilities: None,
                resume_token: None,
            },
        )
        .await;
        assert_eq!(ack.header.ty, FrameType::HelloAck, "owner HELLO: {ack:?}");

        let consumer = bounded(SubcConsumer::connect(
            &connection_path,
            ConsumerOptions {
                handshake_timeout: DEADLINE,
                call_timeout: DEADLINE,
                ..ConsumerOptions::default()
            },
        ))
        .await
        .unwrap();

        Self {
            connection_path,
            tasks,
            consumer,
            _owner: owner,
        }
    }

    async fn request(
        &self,
        route: &RouteHandle,
        method: &str,
        params: Value,
    ) -> Result<Value, CallError> {
        bounded(self.consumer.request(
            route,
            serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
            call_options(None),
        ))
        .await
        .map(|bytes| serde_json::from_slice::<Value>(&bytes).unwrap()["result"].clone())
    }

    // Opens a plain local route, waits until Approvals reports healthy (its store
    // is open), then triggers a refusal, which Approvals logs at INFO.
    async fn connect_and_trigger_refusal_log(&self) -> RouteHandle {
        let deadline = tokio::time::Instant::now() + STARTUP_BUDGET;
        let route = loop {
            let attempt = tokio::time::timeout(
                DEADLINE,
                self.consumer.open_route(
                    target(),
                    BindIdentity::new("plain-direct", "untrusted-plain-direct"),
                    call_options(None),
                ),
            )
            .await;
            match attempt {
                Ok(Ok(route)) => break route,
                Ok(Err(error)) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "route to cingulate did not open: {error:?}"
                    );
                }
                Err(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "route to cingulate timed out"
                    );
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        loop {
            let last_health = match self.request(&route, "health.check", json!({})).await {
                // The daemon in this test delivers no settings, and Approvals has
                // to say so. Apart from that it works.
                Ok(value) if value["detail"] == "settings not read: not_supported" => break,
                Ok(value) => value.to_string(),
                Err(error) => format!("{error:?}"),
            };
            assert!(
                tokio::time::Instant::now() < deadline,
                "cingulate did not become healthy: {last_health}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Plain local programs may not list operator cards, so this is refused
        // and logged as `request refused` before the error reply is sent.
        let refused = self
            .request(&route, "consent.list_pending", json!({}))
            .await;
        assert!(
            refused.is_err(),
            "plain local caller must not list operator cards, got {refused:?}"
        );
        route
    }

    async fn stop(mut self) {
        bounded(self.consumer.close()).await;
        for task in &self.tasks {
            task.0.abort();
        }
        // Await cancellation before removing the scratch store and connection file.
        for task in &mut self.tasks {
            let result = bounded(&mut task.0).await;
            assert!(result.is_ok() || result.unwrap_err().is_cancelled());
        }
    }
}

fn drain_into(
    mut reader: impl Read + Send + 'static,
    sink: Arc<Mutex<Vec<u8>>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => sink.lock().unwrap().extend_from_slice(&buffer[..n]),
            }
        }
    })
}

struct RunningModule {
    child: Child,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    drain_threads: Vec<thread::JoinHandle<()>>,
}

impl RunningModule {
    fn spawn(
        scratch_root: &Path,
        data_home: &Path,
        connection_path: &Path,
        nonce: &str,
        module_id_env: Option<&str>,
    ) -> Self {
        let mut command = isolated_command(scratch_root, data_home);
        command
            .arg("--subc")
            .arg(connection_path)
            .env("SUBC_LAUNCH_NONCE", nonce)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(module_id) = module_id_env {
            command.env("SUBC_MODULE_ID", module_id);
        } else {
            command.env_remove("SUBC_MODULE_ID");
        }
        let mut child = command.spawn().expect("spawn ck-cingulate");
        let child_stdout = child.stdout.take().expect("piped stdout");
        let child_stderr = child.stderr.take().expect("piped stderr");
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let drain_threads = vec![
            drain_into(child_stdout, stdout.clone()),
            drain_into(child_stderr, stderr.clone()),
        ];
        Self {
            child,
            stdout,
            stderr,
            drain_threads,
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for handle in self.drain_threads.drain(..) {
            let _ = handle.join();
        }
    }

    fn stderr_text(&self) -> String {
        let bytes = self.stderr.lock().unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn stdout_text(&self) -> String {
        let bytes = self.stdout.lock().unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Drop for RunningModule {
    fn drop(&mut self) {
        self.kill();
    }
}

// Isolates every XDG home (plus HOME and the Windows home variables) under the
// scratch root, so neither the store nor the logger can touch the real data
// folder of whoever runs the tests. Launch and logger overrides from the test
// runner's environment are removed unless a test sets them explicitly.
fn isolated_command(scratch_root: &Path, data_home: &Path) -> Command {
    let runtime = scratch_root.join("xdg-runtime");
    let config = scratch_root.join("xdg-config");
    let state = scratch_root.join("xdg-state");
    let home = scratch_root.join("home");
    let tmp = scratch_root.join("tmp");
    for dir in [&runtime, &config, &state, &home, &tmp] {
        fs::create_dir_all(dir).unwrap();
    }

    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"));
    command
        .current_dir(scratch_root)
        .env("XDG_DATA_HOME", data_home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_STATE_HOME", &state)
        .env("HOME", &home)
        .env("LOCALAPPDATA", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &config)
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env_remove("SUBC_MODULE_ID")
        .env_remove("SUBC_LAUNCH_NONCE")
        .env_remove("SUBC_LAUNCH_NONCE_FD")
        .env_remove("SUBC_LAUNCH_NONCE_PIPE")
        .env_remove("SUBC_LAUNCH_NONCE_PIPE_FALLBACK")
        .env_remove("SUBC_REGISTRATION_FD")
        .env_remove("SUBC_REGISTRATION_PIPE")
        .env_remove("SUBC_HELPER_CLAIM_FD")
        .env_remove("SUBC_HELPER_CLAIM_PIPE")
        .env_remove("SUBC_HELPER_PARENT_PID")
        .env_remove("SUBC_DAEMON_PID")
        .env_remove("SUBC_CONNECTION_FILE")
        .env_remove("CK_LOG")
        .env_remove("CK_LOG_MAX_AGE_DAYS")
        .env_remove("CK_LOG_ALARM_SEGMENT_MB");
    command
}

fn assert_owner_only_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "log folder {} mode", path.display());
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

async fn segment_with_line(logs_dir: &Path, needle: &str) -> (PathBuf, String) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        if let Ok(entries) = fs::read_dir(logs_dir) {
            let mut files: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(OsStr::to_str)
                        .is_some_and(|name| {
                            name.starts_with("cingulate.") && name.ends_with(".log")
                        })
                })
                .collect();
            files.sort();
            for path in files {
                if let Ok(text) = fs::read_to_string(&path) {
                    if text.contains(needle) {
                        return (path, text);
                    }
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no segment under {} contained {needle:?}",
            logs_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn assert_valid_refusal_line(text: &str) -> cortexkit_log::ParsedLine<'_> {
    let line = text
        .lines()
        .find(|line| line.contains("request refused"))
        .unwrap_or_else(|| panic!("log text has no `request refused` line:\n{text}"));
    let parsed = parse_line(line)
        .unwrap_or_else(|error| panic!("line {line:?} is not cortexkit-log/v1: {error}"));
    assert_eq!(parsed.module_id, "cingulate", "{line}");
    assert_eq!(parsed.level, ParsedLevel::Info, "{line}");
    parsed
}

#[test]
fn cli_info_and_doctor_leave_data_folder_empty() {
    for args in [
        vec!["--version"],
        vec!["--manifest"],
        vec!["doctor", "manifest"],
        vec!["doctor", "check", "--json"],
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let data_home = scratch.path().join("data");
        fs::create_dir(&data_home).unwrap();

        let output = isolated_command(scratch.path(), &data_home)
            .args(&args)
            .env("SUBC_MODULE_ID", "cingulate")
            .output()
            .expect("run ck-cingulate");
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(
            fs::read_dir(&data_home).unwrap().count(),
            0,
            "{args:?} wrote into the empty data folder"
        );
        assert!(
            !scratch.path().join("home").join(".local").exists(),
            "{args:?} wrote under HOME"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn supervised_start_writes_parseable_owner_only_log() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().to_path_buf();
    let data_home = root.join("data");
    fs::create_dir(&data_home).unwrap();

    let nonce = "test-launch-cingulate-supervised";
    let daemon = TestDaemon::start(&root, nonce).await;
    let mut module = RunningModule::spawn(
        &root,
        &data_home,
        &daemon.connection_path,
        nonce,
        Some("cingulate"),
    );

    daemon.connect_and_trigger_refusal_log().await;

    let logs_dir = data_home.join("cortexkit").join("cingulate").join("logs");
    assert!(
        logs_dir.is_dir(),
        "log folder missing: {}",
        logs_dir.display()
    );
    assert_owner_only_dir(&logs_dir);

    let (segment, text) = segment_with_line(&logs_dir, "request refused").await;
    let name = segment.file_name().and_then(OsStr::to_str).unwrap();
    assert!(name.starts_with("cingulate.") && name.ends_with(".log"));
    let parsed = assert_valid_refusal_line(&text);
    assert_eq!(parsed.logger, "cingulate", "{text}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(&segment).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "log file mode for {}", segment.display());
    }

    module.kill();
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_log_folder_still_registers_and_answers_on_stderr() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().to_path_buf();
    let data_home = root.join("data");
    let module_dir = data_home.join("cortexkit").join("cingulate");
    fs::create_dir_all(&module_dir).unwrap();
    // A regular file where the log directory belongs: creating or opening the
    // log directory must fail, and Approvals must still start and serve.
    fs::write(module_dir.join("logs"), b"not a directory").unwrap();

    let nonce = "test-launch-cingulate-blocked-logs";
    let daemon = TestDaemon::start(&root, nonce).await;
    let mut module = RunningModule::spawn(
        &root,
        &data_home,
        &daemon.connection_path,
        nonce,
        Some("cingulate"),
    );

    // Registers, opens its store and answers both health.check and a request.
    daemon.connect_and_trigger_refusal_log().await;
    assert!(
        module.child.try_wait().unwrap().is_none(),
        "module exited early; stderr:\n{}\nstdout:\n{}",
        module.stderr_text(),
        module.stdout_text()
    );

    // stderr receives cortexkit-log/v1 lines when the log folder is unavailable.
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let stderr = module.stderr_text();
        if stderr.contains("request refused") {
            assert!(
                stderr.contains("log directory unavailable; falling back to stderr"),
                "stderr lacks fallback notice:\n{stderr}"
            );
            assert_valid_refusal_line(&stderr);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stderr lacks log lines:\n{stderr}\nstdout:\n{}",
            module.stdout_text()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(module_dir.join("logs").is_file());

    module.kill();
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_module_id_env_still_logs_to_module_folder() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().to_path_buf();
    let data_home = root.join("data");
    fs::create_dir(&data_home).unwrap();

    let nonce = "test-launch-cingulate-no-module-id-env";
    let daemon = TestDaemon::start(&root, nonce).await;
    let mut module = RunningModule::spawn(&root, &data_home, &daemon.connection_path, nonce, None);

    daemon.connect_and_trigger_refusal_log().await;

    let logs_dir = data_home.join("cortexkit").join("cingulate").join("logs");
    let (_, text) = segment_with_line(&logs_dir, "request refused").await;
    assert_valid_refusal_line(&text);

    module.kill();
    daemon.stop().await;
}
