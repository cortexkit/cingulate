#[path = "support/local_secret_cards.rs"]
mod local_secret_cards;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeSet, fs};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_decode::ConsentRequest;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::corpus;

#[tokio::test]
async fn local_secret_cards_served_v1_vectors_regenerate_with_current_sudo_subject() {
    assert_regenerates(local_secret_cards::CORPUS).await;
}

#[tokio::test]
async fn local_secret_cards_served_v1_1_vectors_regenerate_byte_for_byte() {
    assert_regenerates(local_secret_cards::CORPUS_V1_1).await;
}

#[tokio::test]
async fn local_secret_cards_served_v1_2_vectors_regenerate_byte_for_byte() {
    assert_fully_regenerates(local_secret_cards::CORPUS_V1_2, 40).await;
}

#[tokio::test]
async fn local_secret_cards_served_v1_3_vectors_regenerate_byte_for_byte() {
    assert_fully_regenerates(local_secret_cards::CORPUS_V1_3, 43).await;
}

async fn assert_fully_regenerates(corpus_name: &str, files: usize) {
    let root = corpus(corpus_name);
    let generated = local_secret_cards::generate(corpus_name).await;
    assert_eq!(generated.len(), files);
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        actual,
        generated.keys().cloned().collect(),
        "corpus file coverage"
    );
    for (name, bytes) in generated {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name} differs");
    }
}

#[test]
fn local_secret_cards_served_inputs_match_aft_manifests() {
    for (corpus_name, pin) in [
        (
            local_secret_cards::CORPUS_V1_2,
            "a826415ddc9274000272defc69c485954214df9844783106e5b05e9dee46524e",
        ),
        (
            local_secret_cards::CORPUS_V1_3,
            "f8345c755a2e85e0160a9e4eecb2f3fb5f692464294df6789d09df060019b550",
        ),
    ] {
        let root = corpus(corpus_name);
        // Reconstruct AFT's manifest using the original request filenames and order.
        let manifest: String = local_secret_cards::CARDS
            .iter()
            .map(|card| {
                let bytes = fs::read(root.join(format!("{card}-request.json"))).unwrap();
                format!("{:x}  {card}.json\n", Sha256::digest(bytes))
            })
            .collect();
        assert_eq!(
            format!("{:x}", Sha256::digest(manifest.as_bytes())),
            pin,
            "{corpus_name}"
        );
    }
}

#[test]
fn local_secret_cards_served_v1_2_vault_statements_match_local_use_v1_2() {
    let pack: Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/secret-local-use-v1.2/vectors.json"
    ))
    .unwrap();
    for (card, case) in [
        ("sudo-vault", "sudo_password-local"),
        ("ssh-vault", "ssh_sign-local"),
    ] {
        let request: Value = serde_json::from_slice(
            &fs::read(corpus(local_secret_cards::CORPUS_V1_2).join(format!("{card}-request.json")))
                .unwrap(),
        )
        .unwrap();
        let sample = pack["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|sample| sample["case"] == case)
            .unwrap();
        let item = &request["secret_use"]["items"][0];
        assert_eq!(
            item["statement_b64url"], sample["statement"]["b64url"],
            "{card}"
        );
        assert_eq!(
            item["request_id"], sample["statement"]["json"]["request_id"],
            "{card}"
        );
    }
}

#[test]
fn local_secret_cards_served_v1_2_only_ssh_files_differ() {
    let old_root = corpus(local_secret_cards::CORPUS_V1_1);
    let new_root = corpus(local_secret_cards::CORPUS_V1_2);
    let names = json_files(&new_root);
    assert_eq!(names.len(), 38);
    assert_eq!(names, json_files(&old_root));
    for name in names {
        let old = fs::read(old_root.join(&name)).unwrap();
        let new = fs::read(new_root.join(&name)).unwrap();
        assert_eq!(old != new, name.starts_with("ssh-"), "{name}");
    }
}

#[test]
fn local_secret_cards_served_v1_3_keeps_the_vault_cards_of_v1_2() {
    let old_root = corpus(local_secret_cards::CORPUS_V1_2);
    let new_root = corpus(local_secret_cards::CORPUS_V1_3);
    let names: BTreeSet<_> = json_files(&new_root)
        .into_iter()
        .filter(|name| !name.starts_with(local_secret_cards::WORKER_SUDO))
        .collect();
    assert_eq!(names, json_files(&old_root));
    for name in names {
        let old = fs::read(old_root.join(&name)).unwrap();
        let new = fs::read(new_root.join(&name)).unwrap();
        let vault = name.starts_with("sudo-vault-") || name.starts_with("ssh-vault-");
        assert_eq!(old == new, vault, "{name}");
    }
}

fn json_files(root: &std::path::Path) -> BTreeSet<String> {
    fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".json"))
        .collect()
}

async fn assert_regenerates(corpus_name: &str) {
    let root = corpus(corpus_name);
    // Only the historical SSH vault statement is invalid under samples v1.2.
    // Keep byte-for-byte regeneration for every other card, including ordinary SSH.
    let cards: Vec<_> = local_secret_cards::CARDS
        .into_iter()
        .filter(|card| *card != "ssh-vault")
        .collect();
    let mut generated = local_secret_cards::generate_cards(corpus_name, &cards).await;
    // The full, unchanged manifest is checked separately; this map is a subset.
    generated.remove("SHA256SUMS");
    assert_eq!(generated.len(), 35);
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS" && !name.starts_with("ssh-vault-"))
        .collect();
    assert_eq!(
        actual,
        generated.keys().cloned().collect(),
        "{corpus_name} file coverage"
    );
    for (name, bytes) in generated {
        let mut pinned = fs::read(root.join(&name)).unwrap();
        if corpus_name == local_secret_cards::CORPUS
            && name.starts_with("sudo-vault-")
            && name != "sudo-vault-request.json"
        {
            // The historical worker stamp names no agent. Only the displayed
            // subject changes when those requests are served today.
            let old = r#""subject":{"label":"reserved:aft"}"#;
            let historical = String::from_utf8(pinned).unwrap();
            assert_eq!(historical.matches(old).count(), 1, "{name}");
            pinned = historical
                .replacen(
                    old,
                    r#""subject":{"label":"Agent Foundational Toolkit"}"#,
                    1,
                )
                .into_bytes();
        }
        assert_eq!(pinned, bytes, "{corpus_name} served vector differs: {name}");
    }
}

#[test]
fn local_secret_cards_served_v1_ssh_with_purpose_is_historically_refused() {
    // Since the vault's samples v1.2, an SSH statement carrying purpose is refused.
    assert_historical_ssh_purpose_refused(local_secret_cards::CORPUS);
}

#[test]
fn local_secret_cards_served_v1_1_ssh_with_purpose_is_historically_refused() {
    // Since the vault's samples v1.2, an SSH statement carrying purpose is refused.
    assert_historical_ssh_purpose_refused(local_secret_cards::CORPUS_V1_1);
}

fn assert_historical_ssh_purpose_refused(corpus_name: &str) {
    let input = fs::read(corpus(corpus_name).join("ssh-vault-request.json")).unwrap();
    let mut params: Value = serde_json::from_slice(&input).unwrap();
    let error = ConsentRequest::decode(params.clone()).unwrap_err();
    assert_eq!(error.code, "elicitation_invalid_request");
    let item = &mut params["secret_use"]["items"][0];
    let bytes = URL_SAFE_NO_PAD
        .decode(item["statement_b64url"].as_str().unwrap())
        .unwrap();
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["program"], "ssh");
    assert!(statement["purpose"].is_string());
    // Removing only purpose must make the same historical statement valid.
    statement.as_object_mut().unwrap().remove("purpose");
    item["statement_b64url"] =
        json!(URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&statement).unwrap()));
    ConsentRequest::decode(params).unwrap();
}

#[test]
fn local_secret_cards_served_manifest_is_pinned_and_covers_exact_bytes() {
    assert_manifest(
        local_secret_cards::CORPUS,
        "e7403ef894a0f53fdffa139d05f0d532586a97dc0841245ba23bf1d6561154cc",
    );
}

#[test]
fn local_secret_cards_served_v1_1_manifest_is_pinned_and_covers_exact_bytes() {
    assert_manifest(
        local_secret_cards::CORPUS_V1_1,
        "03777d4271f479f65301f9ebfa5499ea7a8db8e8148335ae62c93fb6714b9566",
    );
}

#[test]
fn local_secret_cards_served_v1_2_manifest_is_pinned_and_covers_exact_bytes() {
    assert_manifest(
        local_secret_cards::CORPUS_V1_2,
        "e66a01564f9bf9a6a68ce70fdde98f15e18753ba7efbd6c27f91c7ca8babe064",
    );
}

#[test]
fn local_secret_cards_served_v1_3_manifest_is_pinned_and_covers_exact_bytes() {
    assert_manifest(
        local_secret_cards::CORPUS_V1_3,
        "3e5abe39da382681f391bc8efa6cdfc47557c3552e2638a7a0de12cd71da2411",
    );
}

fn assert_manifest(corpus_name: &str, pin: &str) {
    let root = corpus(corpus_name);
    let manifest = fs::read(root.join("SHA256SUMS")).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&manifest)),
        pin,
        "{corpus_name} manifest pin"
    );
    let mut listed = BTreeSet::new();
    for line in std::str::from_utf8(&manifest).unwrap().lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        assert!(!name.contains('/') && name != "SHA256SUMS");
        assert!(listed.insert(name.to_owned()), "duplicate path {name}");
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(root.join(name)).unwrap())),
            digest,
            "{name}"
        );
    }
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    assert_eq!(
        actual, listed,
        "manifest must cover every file except itself"
    );
}
