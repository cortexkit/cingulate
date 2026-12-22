#[path = "../tests/support/config_plan.rs"]
mod config_plan;
#[path = "../tests/support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "../tests/support/config_plan_files.rs"]
mod config_plan_files;
#[path = "../tests/support/config_plan_local.rs"]
#[allow(dead_code)]
mod config_plan_local;
#[path = "../tests/support/phone.rs"]
#[allow(dead_code)]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "../tests/support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

use std::{fs, path::PathBuf};

#[tokio::main]
async fn main() {
    let source = support::corpus(config_plan_files::CORPUS);
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (root, check) = match args.as_slice() {
        [] => (source.clone(), false),
        [flag] if flag == "--check" => (source.clone(), true),
        [flag, path] if flag == "--output" => (PathBuf::from(path), false),
        _ => panic!("usage: generate_config_plan_files_vectors [--check | --output DIRECTORY]"),
    };
    let files = config_plan_files::generate(&source).await;
    if !check {
        fs::create_dir_all(&root).unwrap();
    }
    for (name, bytes) in &files {
        if check {
            assert_eq!(fs::read(root.join(name)).unwrap(), *bytes, "{name}");
        } else {
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    println!(
        "{} {} files from the Cingulate handler and manifest",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}
