use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{Body, Duration, LocalProgram, Statement, StatementError, Undoable};
use serde_json::{json, Value};

fn file(version: u8) -> Value {
    let mut statement = json!({
        "v": format!("ck-secret-local-use-statement/v{version}"),
        "request_id": "01HF7YAT000000000000000001",
        "member_id": "fed-computer:22222222222222222222222222222222",
        "scope": {"kind": "head", "owner": "example", "ref": "cedar", "epoch": 7},
        "agent_id": "cedar",
        "coverage": "scope",
        "durations": ["once"],
        "request_expires_at_ms": 1_700_000_600_000_u64,
        "program": "file",
        "use": "program_input",
        "secret": {"name": "restic-repo", "kind": "agent_api_key", "incarnation": "example"},
        "run": {"path": "/bin/restic", "sha256": "ab".repeat(32), "args": []},
        "workdir": "/home/alice",
        "purpose": "Back up the garden notebook.",
        "expects": "",
        "undoable": "unknown"
    });
    if version == 2 {
        statement["mode"] = json!("fleet");
    }
    statement
}

fn read(value: &Value) -> Result<Statement, StatementError> {
    Statement::decode(serde_jcs::to_vec(value).unwrap())
}

fn refuse(change: impl Fn(&mut Value), expected: StatementError) {
    for version in [1, 2] {
        let mut statement = file(version);
        change(&mut statement);
        let error = read(&statement).unwrap_err();
        assert_eq!(error, expected, "v{version}: {statement}");
        let encoded = URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&statement).unwrap());
        assert_eq!(Statement::decode_retained(&encoded).unwrap_err(), expected);
    }
}

#[test]
fn both_program_input_versions_give_the_signed_facts() {
    for version in [1, 2] {
        let mut file = file(version);
        if version == 2 {
            file["run"]["path"] = json!(r"C:\Tools/restic.exe");
            file["run"]["file"] = json!(r"C:\Programs\restic.exe");
            file["workdir"] = json!(r"C:/Users\Alice");
        }
        let statement = read(&file).unwrap();
        let Body::LocalProgram(body) = statement.body() else {
            panic!("expected a local program")
        };
        let LocalProgram::File {
            secret,
            run,
            purpose,
            expects,
            undoable,
        } = &body.program
        else {
            panic!("expected program input")
        };
        assert_eq!(body.version, version);
        assert_eq!(statement.is_fleet(), version == 2);
        assert_eq!(body.durations, [Duration::Once]);
        assert_eq!(body.workdir, file["workdir"].as_str().unwrap());
        assert_eq!(secret.kind, "agent_api_key");
        assert_eq!(
            run.name(),
            if version == 2 { "restic.exe" } else { "restic" }
        );
        assert_eq!(run.file.as_deref(), file["run"]["file"].as_str());
        assert_eq!(run.sha256, "ab".repeat(32));
        assert!(run.argument_lines().is_empty());
        assert_eq!(purpose, "Back up the garden notebook.");
        assert_eq!(expects, "");
        assert_eq!(*undoable, Undoable::Unknown);
    }
}

#[test]
fn program_input_requires_its_own_members_and_only_once() {
    use StatementError::ProgramMember;
    for member in ["command", "target", "key", "asking_member_id"] {
        refuse(|s| s[member] = Value::Null, ProgramMember(member));
    }
    refuse(
        |s| s["asking_member_id"] = json!("fed-computer:33333333333333333333333333333333"),
        ProgramMember("asking_member_id"),
    );
    refuse(|s| s["use"] = json!("sudo_password"), ProgramMember("use"));
    for kind in [json!("ephemeral"), json!("Head"), Value::Null] {
        refuse(
            |s| s["scope"]["kind"] = kind.clone(),
            ProgramMember("scope.kind"),
        );
    }
    let mut worker = file(2);
    worker["scope"]["kind"] = json!("worker");
    assert!(read(&worker).is_ok());
    refuse(
        |s| s["secret"]["kind"] = json!("local_program"),
        ProgramMember("secret.kind"),
    );
    for (pointer, member) in [
        ("/run", "run"),
        ("/workdir", "workdir"),
        ("/purpose", "purpose"),
        ("/expects", "expects"),
        ("/undoable", "undoable"),
        ("/run/file", "run.file"),
        ("/run/path", "run.path"),
        ("/run/args", "run.args"),
    ] {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        refuse(
            |s| s.pointer_mut(parent).unwrap()[key] = Value::Null,
            ProgramMember(member),
        );
    }
    refuse(|s| s["run"]["extra"] = json!(true), ProgramMember("run"));
    refuse(|s| s["purpose"] = json!(""), ProgramMember("purpose"));
    refuse(|s| s["undoable"] = json!("maybe"), StatementError::Members);
    for durations in [
        json!([]),
        json!(["hour"]),
        json!(["once", "once"]),
        json!(["once", "hour"]),
    ] {
        refuse(
            |s| s["durations"] = durations.clone(),
            StatementError::Durations,
        );
    }
}

#[test]
fn program_input_checks_each_path_in_bytes_and_does_not_clean_it() {
    use StatementError::*;
    for (pointer, member) in [
        ("/run/path", "run.path"),
        ("/run/file", "run.file"),
        ("/workdir", "workdir"),
    ] {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        for (text, error) in [
            ("".into(), ProgramPathLength(member)),
            (format!("/{}", "é".repeat(512)), ProgramPathLength(member)),
            ("bin/restic".into(), ProgramPathAbsolute(member)),
            (r"C:restic.exe".into(), ProgramPathAbsolute(member)),
            ("/bin/./restic".into(), ProgramPathDotPart(member)),
            ("/bin/../restic".into(), ProgramPathDotPart(member)),
            (r"C:\bin/../restic.exe".into(), ProgramPathDotPart(member)),
            (r"C:/bin\.\restic.exe".into(), ProgramPathDotPart(member)),
        ] {
            refuse(|s| s.pointer_mut(parent).unwrap()[key] = json!(text), error);
        }
        let mut statement = file(1);
        statement.pointer_mut(parent).unwrap()[key] = json!(format!("/a{}", "é".repeat(511)));
        assert!(read(&statement).is_ok(), "valid 1024-byte {member}");
    }
    refuse(
        |s| s["run"]["file"] = s["run"]["path"].clone(),
        ProgramFileSamePath,
    );
}

#[test]
fn program_input_checks_sha256_and_both_argument_limits() {
    use StatementError::*;
    for sha256 in [
        "a".repeat(63),
        "a".repeat(65),
        "AB".repeat(32),
        "g".repeat(64),
    ] {
        refuse(|s| s["run"]["sha256"] = json!(sha256), ProgramSha256);
    }
    refuse(|s| s["run"]["args"] = json!(vec![""; 65]), ProgramArgCount);
    refuse(
        |s| s["run"]["args"] = json!(["é".repeat(1024), "b"]),
        ProgramArgBytes,
    );
    refuse(|s| s["run"]["args"] = json!([1]), ProgramMember("run.args"));
    let mut statement = file(1);
    statement["run"]["args"] = json!(vec!["é".repeat(16); 64]);
    assert!(
        read(&statement).is_ok(),
        "valid 64 arguments totaling 2048 bytes"
    );
}

#[test]
fn program_input_refuses_hidden_text_in_every_path_and_argument() {
    use StatementError::ProgramHidden;
    for ch in [
        '\n', '\u{0085}', '\u{200f}', '\u{202e}', '\u{200d}', '\u{fe0f}', '\u{2029}', '\u{2007}',
        '\u{2800}',
    ] {
        for (pointer, member) in [
            ("/run/path", "run.path"),
            ("/run/file", "run.file"),
            ("/workdir", "workdir"),
        ] {
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            refuse(
                |s| s.pointer_mut(parent).unwrap()[key] = json!(format!("/bin/a{ch}b")),
                ProgramHidden(member),
            );
        }
        refuse(
            |s| s["run"]["args"] = json!([format!("a{ch}b")]),
            ProgramHidden("run.args"),
        );
    }
}

#[test]
fn program_input_argument_lines_preserve_each_argument_boundary() {
    fn lines(args: &[&str]) -> Vec<String> {
        let mut statement = file(2);
        statement["run"]["args"] = json!(args);
        let decoded = read(&statement).unwrap();
        let Body::LocalProgram(body) = decoded.body() else {
            panic!("expected a local program")
        };
        let LocalProgram::File { run, .. } = &body.program else {
            panic!("expected program input")
        };
        run.argument_lines()
    }
    assert_eq!(
        lines(&[
            "",
            "a b",
            r#"a"b\c"#,
            r"C:\Users\alice",
            r"\d+",
            "שלום",
            "e\u{301}",
            "🪴"
        ]),
        [
            r#""""#,
            r#""a b""#,
            r#""a\"b\\c""#,
            r"C:\Users\alice",
            r"\d+",
            "שלום",
            "e\u{301}",
            "🪴"
        ]
    );
    assert_ne!(lines(&[]), lines(&[""]));
    assert_ne!(lines(&["a b"]), lines(&["a", "b"]));
    // Every argument of up to five of the characters that matter has a line of its own.
    let mut arguments = vec![String::new()];
    let mut start = 0;
    for _ in 0..5 {
        let end = arguments.len();
        for i in start..end {
            for ch in ['a', ' ', '"', '\\'] {
                arguments.push(format!("{}{ch}", arguments[i]));
            }
        }
        start = end;
    }
    let all: std::collections::HashSet<_> = arguments
        .iter()
        .map(|argument| lines(&[argument]).remove(0))
        .collect();
    assert_eq!(all.len(), arguments.len());
}
