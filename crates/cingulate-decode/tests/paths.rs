//! Where a filing names an absolute path, it may be written as macOS and Linux
//! write it or as Windows does. Each case runs through every such field.

use cingulate_decode::{AccessRequest, ConsentRequest};
use serde_json::{json, Value};

const ACCEPTED: [&str; 12] = [
    "/",
    "/home/zoe/report.txt",
    // Allowed in a name there, and not a Windows path.
    r"/home/zoe/a\b:c",
    // The rule for these paths looks at the first character only.
    "/home//zoe/../report.txt/",
    r"C:\Users\zoe\report.txt",
    r"C:\Program Files\Git\bin\bash.exe",
    r"C:\",
    r"Z:\...\.git\..config",
    r"\\server\share\folder\a.txt",
    r"\\server\share",
    r"\\10.0.0.7\C$\Größe.txt",
    r"C:\Users\zoe\a (1).txt",
];

const REFUSED: [&str; 30] = [
    "",
    "report.txt",
    r"Users\zoe\report.txt",
    r"\Users\zoe\report.txt",
    "~/report.txt",
    "C:",
    "C:report.txt",
    r"c:\Users\zoe\report.txt",
    r"CC:\report.txt",
    "C:/Users/zoe/report.txt",
    r"C:\Users/zoe\report.txt",
    r"\\server/share\a.txt",
    r"C:\Users\.\report.txt",
    r"C:\Users\..\report.txt",
    r"C:\Users\\report.txt",
    r"C:\\Users\report.txt",
    r"C:\Users\zoe\",
    r"\\server\share\",
    r"\\server\share\folder\\a.txt",
    r"\\server\share\..\a.txt",
    r"\\server",
    r"\\server\",
    r"\\\share\a.txt",
    r"\\.\PhysicalDrive0",
    r"\\?\C:\Users\zoe\report.txt",
    r"\\?\UNC\server\share\report.txt",
    r"\\?\GLOBALROOT\Device",
    r"C:\Users\zoe\report.txt:hidden",
    r"\\server\share\a.txt:hidden",
    "C:\\Users\\zoe\\report.txt\0",
];

fn tool(path: &str) -> Value {
    json!({
        "kind": "tool_permission", "call_key": "call-1", "tool": "read", "operation": "read",
        "paths": [path], "reason": "Read it.", "args_hash": "hash", "pattern": "*"
    })
}

fn macos(path: &str) -> Value {
    json!({"kind": "macos_permission", "folder": path, "program": "Editor", "steps": "Allow it."})
}

fn sandbox(always: Value) -> Value {
    json!({"kind": "sandbox_escape", "sandbox_escape": {
        "call_key": "call-1", "command": "make", "cwd": "/work", "shell": "/bin/sh",
        "escapes_level": "standard", "background": false, "reason": "Build it.",
        "expires_in_ms": 60_000, "always_programs": always
    }})
}

fn decode(body: Value) -> Result<(), String> {
    let result = if body["kind"] == "sandbox_escape" {
        ConsentRequest::decode(body).map(|_| ())
    } else {
        AccessRequest::decode(body).map(|_| ())
    };
    result.map_err(|refusal| {
        assert_eq!(refusal.code, "elicitation_invalid_request");
        refusal.message
    })
}

/// The path in every field that takes one, with the start of its refusal.
fn filings(path: &str) -> Vec<(&'static str, Value)> {
    let always = json!({"project_root": "/other", "programs": ["/bin/make"]});
    let mut filings = vec![
        ("paths must", tool(path)),
        ("folder must be absolute", macos(path)),
    ];
    for (field, refusal) in [
        ("cwd", "invalid sandbox_escape cwd"),
        ("shell", "invalid sandbox_escape shell"),
    ] {
        let mut body = sandbox(always.clone());
        body["sandbox_escape"][field] = json!(path);
        filings.push((refusal, body));
    }
    for (field, value, refusal) in [
        (
            "project_root",
            json!(path),
            "invalid sandbox_escape always_programs.project_root",
        ),
        (
            "programs",
            json!([path]),
            "invalid sandbox_escape always_programs.programs",
        ),
        (
            "worktrees",
            json!([path]),
            "invalid sandbox_escape always_programs.worktrees",
        ),
    ] {
        let mut always = always.clone();
        always[field] = value;
        filings.push((refusal, sandbox(always)));
    }
    filings
}

#[test]
fn every_path_field_takes_both_forms() {
    for path in ACCEPTED {
        for (field, body) in filings(path) {
            assert_eq!(decode(body), Ok(()), "{field}: {path:?}");
        }
    }
}

#[test]
fn every_path_field_refuses_what_is_no_plain_absolute_path() {
    for path in REFUSED {
        for (refusal, body) in filings(path) {
            let message = decode(body).expect_err(path);
            assert!(message.starts_with(refusal), "{path:?}: {message}");
        }
    }
}

#[test]
fn a_worktree_is_not_the_project_root_in_other_letters_on_windows() {
    let with = |root: &str, worktree: &str| {
        decode(sandbox(json!({
            "project_root": root, "programs": ["/bin/make"], "worktrees": [worktree]
        })))
    };
    let refused = Err("invalid sandbox_escape always_programs.worktrees".to_owned());
    assert_eq!(with(r"C:\src\app", r"C:\src\app"), refused);
    assert_eq!(with(r"C:\src\app", r"C:\Src\APP"), refused);
    assert_eq!(with(r"C:\src\app", r"C:\src\app-2"), Ok(()));
    assert_eq!(with("/src/app", "/src/app"), refused);
    assert_eq!(with("/src/app", "/src/App"), Ok(()));
}

#[test]
fn decode_still_refuses_noncanonical_windows_spellings_a_request_may_report() {
    // `covers` in `cingulate-grant` reads a running program's `c:\…` folder, but
    // paths decoded here keep the one canonical spelling and `/` rule they had.
    use cingulate_decode::paths::{is_absolute, same_place};
    assert!(same_place(r"C:\src\app", r"c:\src\app"));
    assert!(!is_absolute(r"c:\src\app"));
    assert!(!is_absolute(r"C:\src\..\app"));
    assert!(is_absolute(r"/src/a\b:c/../"));

    for root in [r"c:\src\app", r"C:\src\..\app", r"C:\src\app\"] {
        assert_eq!(
            decode(sandbox(json!({
                "project_root": root, "programs": ["/bin/make"]
            }))),
            Err("invalid sandbox_escape always_programs.project_root".to_owned()),
            "{root}"
        );
        assert_eq!(
            decode(sandbox(json!({
                "project_root": r"C:\other", "programs": ["/bin/make"], "worktrees": [root]
            }))),
            Err("invalid sandbox_escape always_programs.worktrees".to_owned()),
            "worktree {root}"
        );
    }
}
