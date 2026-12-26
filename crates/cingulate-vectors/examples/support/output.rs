//! Each example uses only one of these command handlers.
#![allow(dead_code)]

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    future::Future,
    path::{Path, PathBuf},
};

#[path = "../../tests/support/frozen_corpus.rs"]
mod frozen_corpus;

pub async fn permissions(
    root: PathBuf,
    generate: impl Future<Output = BTreeMap<&'static str, Vec<u8>>>,
    label: &str,
) {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    let check = !args.is_empty();
    let files = generate.await;
    for (name, bytes) in &files {
        if check {
            assert_eq!(&fs::read(root.join(name)).unwrap(), bytes, "{name}");
        } else if *name != "README.md" {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    report(check, files.len(), label);
}

fn report(check: bool, files: usize, label: &str) {
    let verb = if check { "Checked" } else { "Generated" };
    println!("{verb} {files} {label}");
}

pub enum ConfigPlanFiles<'a> {
    Complete(&'a str),
    WithFrozen(&'a [&'a str]),
}

pub async fn config_plan(
    source: &Path,
    example: &str,
    generate: impl Future<Output = BTreeMap<String, Vec<u8>>>,
    contents: ConfigPlanFiles<'_>,
) {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (root, check) = match args.as_slice() {
        [] => (source.to_owned(), false),
        [flag] if flag == "--check" => (source.to_owned(), true),
        [flag, path] if flag == "--output" => (PathBuf::from(path), false),
        _ => panic!("usage: {example} [--check | --output DIRECTORY]"),
    };
    let with_frozen = matches!(contents, ConfigPlanFiles::WithFrozen(_));
    if with_frozen {
        fs::create_dir_all(&root).unwrap();
    }
    let mut files = generate.await;
    let label = match contents {
        ConfigPlanFiles::WithFrozen(names) => {
            frozen_corpus::extend(source, names, &mut files);
            files.insert(
                "README.md".into(),
                fs::read(source.join("README.md")).unwrap(),
            );
            let sums: String = files
                .iter()
                .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
                .collect();
            files.insert("SHA256SUMS".into(), sums.into_bytes());
            "files from the Cingulate handler"
        }
        ConfigPlanFiles::Complete(label) => {
            if !check {
                fs::create_dir_all(&root).unwrap();
            }
            label
        }
    };
    for (name, bytes) in &files {
        let path = root.join(name);
        if !check {
            fs::write(path, bytes).unwrap();
        } else if with_frozen {
            assert_eq!(fs::read(path).unwrap(), *bytes);
        } else {
            assert_eq!(fs::read(path).unwrap(), *bytes, "{name}");
        }
    }
    report(check, files.len(), label);
}
