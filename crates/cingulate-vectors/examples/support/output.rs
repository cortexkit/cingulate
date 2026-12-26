use std::{collections::BTreeMap, fs, future::Future, path::PathBuf};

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
