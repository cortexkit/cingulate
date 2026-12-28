//! The real program asks a small stand-in for the CortexKit service about the run.
use std::{os::unix::net::UnixListener, sync::mpsc, thread, time::Duration};

use cortexkit_restore::plan::Plan;
use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use subc_transport::{
    authenticate_server,
    connection_file::{self, ConnectionInfo, Endpoint, LocalEndpoint},
    read_frame, write_atomic_with_local_endpoint, write_frame,
};

use super::*;

const RUN: &str = "rr_example";
const DEADLINE: Duration = Duration::from_secs(10);

/// Answers one question on channel 0, and says what was asked.
fn answer_once(setup: &Setup, ty: FrameType, reply: Value) -> mpsc::Receiver<Value> {
    let socket = setup._tmp.path().join("s");
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let info = ConnectionInfo {
        schema: 1,
        wire_version: Some(PROTOCOL_VERSION),
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: 1,
        }],
        key: connection_file::generate_key().unwrap(),
        daemon_id: connection_file::generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "0.39.0".into(),
    };
    let endpoint = LocalEndpoint::Unix { path: socket };
    write_atomic_with_local_endpoint(setup.connection_file(), &info, Some(&endpoint)).unwrap();
    let (asked, question) = mpsc::channel();
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = tokio::net::UnixListener::from_std(listener).unwrap();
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
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(request.header.channel, 0);
            asked
                .send(serde_json::from_slice(&request.body).unwrap())
                .unwrap();
            let frame = Frame::build(
                ty,
                Flags::new(false, Priority::Passive, false),
                0,
                0,
                request.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            write_frame(&mut stream, &frame).await.unwrap();
            // The program closes the connection when it has read the answer.
            let _ = read_frame(&mut stream).await;
        });
    });
    question
}

fn running(setup: &Setup, phase: &str) -> Value {
    let plan = json!({
        "schema":"cortexkit.restore-plan/v1", "this_computer":false, "joined":false,
        "lost":{"name":"Study", "machine_id":setup.handoff["computer"]["machine_id"]},
        "here":{"machine_id":"new"},
        "backup":{"account_id":"account", "device":"old", "manifest_id":"backup",
                  "commit_hash":"a".repeat(64), "made_at_ms":1},
        "modules":[]
    });
    let digest = Plan::from_value(plan.clone())
        .unwrap()
        .canonical_digest()
        .unwrap();
    json!({
        "op":"restore.run", "run":RUN, "state":"running", "confirmed_at_ms":2,
        "plan_sha256":digest, "plan":plan,
        "step":{"module":"cingulate", "phase":phase, "folder":setup.folder, "undo":setup.undo,
                "document_sha256":cortexkit_restore::folder::restore_json_sha256(&setup.folder).unwrap()}
    })
}

fn place_in_run(setup: &Setup, status: i32) -> Value {
    let args = [setup.folder.as_os_str()]
        .into_iter()
        .chain(["--run", RUN, "--json"].map(OsStr::new));
    setup.command(args, status).pop().unwrap()
}

#[test]
fn a_run_that_the_service_confirms_brings_the_answers_back() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    create_private_dir(&setup.undo).unwrap();
    let question = answer_once(&setup, FrameType::Response, running(&setup, "place"));
    assert_eq!(place_in_run(&setup, 0)["result"], "placed");
    assert_eq!(
        question.recv_timeout(DEADLINE).unwrap(),
        json!({"op":"restore.run", "run":RUN})
    );
    assert!(setup.live.is_file());
}

#[test]
fn a_run_that_the_service_does_not_confirm_changes_nothing() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    create_private_dir(&setup.undo).unwrap();
    let mut finished = running(&setup, "place");
    finished["state"] = json!("finished");
    let refused = |code: &str| json!({"code":code, "message":"no"});
    for (ty, reply) in [
        (FrameType::Error, refused("run_unknown")),
        // A service from before restores.
        (FrameType::Error, refused("unknown_control_op")),
        (FrameType::Response, finished),
        (FrameType::Response, running(&setup, "check")),
        (FrameType::Response, json!({"op":"restore.run"})),
    ] {
        let question = answer_once(&setup, ty, reply.clone());
        assert_eq!(place_in_run(&setup, 1)["code"], "run_unknown", "{reply}");
        question.recv_timeout(DEADLINE).unwrap();
        assert!(!setup.home.exists());
    }
}
