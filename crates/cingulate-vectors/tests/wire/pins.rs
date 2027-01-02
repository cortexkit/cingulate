use crate::support;

use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path},
};

use sha2::{Digest, Sha256};
use support::{corpus, REQUESTER_ORDER};

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn pin(name: &str, expected: &str) {
    pin_at(&corpus(name), expected);
}

fn pin_at(root: &Path, expected: &str) {
    assert_eq!(
        sha256(&fs::read(root.join("SHA256SUMS")).unwrap()),
        expected,
        "{} manifest pin",
        root.display()
    );
}

fn coverage(name: &str, count: usize) {
    coverage_beside(name, count, &[]);
}

/// `coverage` for a corpus that also holds the named subfolders, which the
/// manifest leaves out because each has a manifest of its own.
fn coverage_beside(name: &str, count: usize, subfolders: &[&str]) {
    coverage_at(&corpus(name), count, subfolders);
}

fn coverage_at(root: &Path, count: usize, subfolders: &[&str]) {
    let name = root.display();
    let manifest = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut listed = BTreeSet::new();
    for line in manifest.lines().filter(|line| !line.is_empty()) {
        let (digest, path) = line.split_once("  ").unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert!(!path.contains('/') && path != "SHA256SUMS");
        assert!(listed.insert(path.to_owned()), "duplicate path {path}");
        assert_eq!(
            sha256(&fs::read(root.join(path)).unwrap()),
            digest,
            "{name}/{path}"
        );
    }
    let mut folders = BTreeSet::new();
    let actual: BTreeSet<String> = fs::read_dir(root)
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let path = entry.file_name().into_string().unwrap();
            if entry.file_type().unwrap().is_dir() {
                assert!(subfolders.contains(&path.as_str()), "{name}/{path}");
                folders.insert(path);
                return None;
            }
            assert!(entry.file_type().unwrap().is_file());
            Some(path)
        })
        .filter(|path| path != "SHA256SUMS")
        .collect();
    assert_eq!(
        folders.len(),
        subfolders.len(),
        "{name} subfolders {folders:?}"
    );
    assert_eq!(listed.len(), count, "{name}");
    assert_eq!(
        actual, listed,
        "manifest must cover every file except itself"
    );
}

#[test]
fn permissions_incomplete_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-incomplete-v1";
    pin(
        name,
        "da6acd5db6ce0f2fdfcd059adc0d7535afc4eaed099b944a6971cd5049036318",
    );
    coverage(name, 10);
}

#[test]
fn permissions_last_read_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-last-read-v1";
    pin(
        name,
        "cdf6fe44d09367ffef613aae9f1074ccdee2484b1f30135e856758d29e0b5717",
    );
    coverage(name, 16);
}

#[test]
fn permissions_no_bus_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-no-bus-v1";
    pin(
        name,
        "02e607fb752555d0f0fd80a414705c13662efff6c851a9abbd005bb9edddb14d",
    );
    coverage(name, 2);
}

#[test]
fn permissions_catalog_state_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-catalog-state-v1";
    pin(
        name,
        "636ede4fa6ea06a61f863f222df9f8e631df69e5e47d4877d4d3aefef9e0230f",
    );
    coverage(name, 2);
}

#[test]
fn permissions_save_unconfirmed_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-save-unconfirmed-v1";
    pin(
        name,
        "dfbc977350d91b885e60e5442972e1353c472315fb318306287698580f38d499",
    );
    coverage(name, 2);
}

#[test]
fn permissions_save_unconfirmed_recording_matches_its_checksum() {
    let input =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inputs/permissions-save-unconfirmed-v1");
    coverage_at(&input, 1, &[]);
}

#[test]
fn permissions_email_scope_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-email-scope-v1";
    pin(
        name,
        "4db05d827b9766c2c25b1cabbc82c9003e285c3f7d13891ded398e1540b64815",
    );
    coverage(name, 28);
}

#[test]
fn grant_payload_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-payload-v1";
    pin(
        name,
        "83d6e4916f361bda71faf9e443e14dabfe8a117a21ae1ebf4e19c2415ec79f4b",
    );
    coverage(name, 3);
}

#[test]
fn grant_payload_v2_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-payload-v2";
    pin(
        name,
        "39bf32a2c66de42ad9fc35b8af2716acd7516d02ec34b66795f45c589a757ee3",
    );
    coverage(name, 3);
}

#[test]
fn grant_card_v2_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-card-v2";
    pin(
        name,
        "f497b67d29a1e21e92f82b63813a83df12fe162f64a046c89f52984a04be7640",
    );
    coverage(name, 2);
}

#[test]
fn grant_payload_v2_1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-payload-v2.1";
    pin(
        name,
        "0158b5dbf106af81c442f78357b57745d8ac2adc88da8fa6e7b4e1fa10a60423",
    );
    coverage(name, 3);
}

#[test]
fn grant_project_folders_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-project-folders-v1";
    pin(
        name,
        "8bcd099feeaf5b26b99088c18bc85010042f5a7027bc8db40df5337c02b770cc",
    );
    coverage(name, 3);
}

#[test]
fn grant_repository_owners_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-repository-owners-v1";
    pin(
        name,
        "8d11bf7e0e37b66a6b41ef1a12bbb4cbb51d9d6e1f26b65214a3d2a24aeb351e",
    );
    coverage(name, 3);
}

#[test]
fn grant_card_v2_1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-card-v2.1";
    pin(
        name,
        "0b38e0ce6941438c50787e290b110320541c8a0234b5940baccc45bd00ad4fe2",
    );
    coverage(name, 2);
}

#[test]
fn grant_card_v2_2_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-card-v2.2";
    pin(
        name,
        "0e6e17d95910d0d1b92a0ac85b3a6d270af1cea3b2dc21bdf6a4e7b40ae46076",
    );
    coverage(name, 2);
}

#[test]
fn grant_card_v2_3_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-card-v2.3";
    pin(
        name,
        "632c4fbd7e39fd342850f261244284ebf38162a02b0dbad5656fcf1d5c20c5a7",
    );
    coverage(name, 2);
}

#[test]
fn grant_secrets_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-secrets-v1";
    pin(
        name,
        "7525a342d6c334c7bb1987147da8f1cbdab35b46a1ed0598fa10be97e39780d4",
    );
    coverage(name, 3);
}

#[test]
fn grant_card_secrets_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-card-secrets-v1";
    pin(
        name,
        "1f158a1437ceee08ab6004d1f9f8f85a20a2d40b291d022d2e842f4a1dec6220",
    );
    coverage(name, 2);
}

#[test]
fn flow_install_grants_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "flow-install-grants-v1";
    pin(
        name,
        "53b0d78b9286244730d6c68301ed26d99dd4439e985545870d39be0a589b0bcf",
    );
    coverage(name, 10);
}

#[test]
fn secret_use_fleet_statements_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-use-fleet-statements-v1";
    pin(
        name,
        "c1ee969a3b7e47180cd0fa41ae54f062816f2d7f1d6464a104d67324a0b4d0a4",
    );
    coverage(name, 77);
}

#[test]
fn secret_use_envelope_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-use-envelope-v1";
    pin(
        name,
        "0f6460c8d4bbfdf875f1c7ca2747e6dbfbe18e9ac6b4fa69d3a5790327f0e0ca",
    );
    coverage(name, 15);
}

#[test]
fn bot_grants_served_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "bot-grants-served-v1";
    pin(
        name,
        "b83be96018857758a6097e10f1aa4f457088c64a7c660b5a324871e4aa456f1f",
    );
    coverage(name, 16);
}

#[test]
fn permissions_entry_row_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-entry-row-v1";
    pin(
        name,
        "f2cb6904ee8d10f77438490ad15a008285652be5a747999c6968ddf53c10742d",
    );
    coverage_beside(name, 2, &["inputs"]);
    let input = corpus(name).join("inputs");
    assert_eq!(
        sha256(&fs::read(input.join("SHA256SUMS")).unwrap()),
        "81a6c3bdc26f098ae12923c200667a045d3715876f1c9267dca8f868716cc521"
    );
    assert_eq!(
        sha256(&fs::read(input.join("cases.json")).unwrap()),
        "f9c24e3f9fa14ec6a536769a2e587a5bfff36dd68630a4cb56067548bcb66fe3"
    );
    assert_eq!(fs::read_dir(input).unwrap().count(), 2);
}

#[test]
fn permissions_secret_fleet_served_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "permissions-secret-fleet-served-v1";
    pin(
        name,
        "65fafb8babbc158ec80324741ec0b0f4aa158b186348de38f431df877a9478e1",
    );
    coverage_beside(name, 10, &["inputs"]);
    let inputs = "permissions-secret-fleet-served-v1/inputs";
    pin(
        inputs,
        "243c57bfe1d486d86ccb54e80923689ce4f2bb2aba7ce411c54651e2a4d02461",
    );
    coverage(inputs, 3);
    assert_eq!(
        fs::read(corpus(inputs).join("removals.json")).unwrap(),
        fs::read(corpus("secret-fleet-readers-v1.1").join("removals.json")).unwrap(),
        "the served frames use the tagged Vault input unchanged"
    );
}

#[test]
fn secret_fleet_readers_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-fleet-readers-v1";
    pin(
        name,
        "3f4ffb1b5ddcba649e6d2eeb5194bb33b584bb4b768917072f8620525ed55b35",
    );
    coverage(name, 6);
}

#[test]
fn tagged_vault_input_manifests_are_pinned_and_cover_exact_bytes() {
    let connect = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inputs/connect-flow-v2.1");
    pin_at(
        &connect,
        "81aa4e1f0ea3e628dfbc6b756bc9f06aff800374fa0ab20619a311702062a22e",
    );
    coverage_at(&connect, 1, &[]);

    let readers = "secret-fleet-readers-v1.1";
    pin(
        readers,
        "19b1aad4fad52d68b7bf6a01c917a25c3be7bc6a1bbb25f5a16588f88991729a",
    );
    coverage(readers, 5);
}

#[test]
fn records_manifest_hash_is_pinned() {
    pin(
        "elicitation-records-v1",
        "8bddf1db36a51e3722de6b05a0427b0001b869747b416718faefc18f4b479e11",
    );
}

#[test]
fn requester_manifest_hash_is_pinned() {
    pin(
        "elicitation-requester-v1",
        "0701f1f3f1ec489a616a4b1ceb46328e93b4f9e524c265036b69880c81b50095",
    );
}

#[test]
fn consent_phone_settled_manifest_hash_is_pinned() {
    pin(
        "consent-phone-settled-v1",
        "14b47bddc9478a0c75da640cd6c04e20b0dbefc3599da2e491da86958ae7f070",
    );
}

#[test]
fn consent_phone_settled_manifest_covers_exact_bytes() {
    coverage("consent-phone-settled-v1", 10);
}

#[test]
fn config_plan_local_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "config-plan-local-v1";
    pin(
        name,
        "e2fdca2fdb07b1bc84c2236e0f4fc09eae0fa6a3f84efcf91e17e9cb18881cd7",
    );
    coverage(name, 8);
}

#[test]
fn config_plan_files_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "config-plan-files-v1";
    pin(
        name,
        "ea96f3bbb8eedbf3d223082d7717f55d635e4a9a71ce2372ae7c53d3e294d06d",
    );
    coverage(name, 17);
}

#[test]
fn config_plan_waiting_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "config-plan-waiting-v1";
    pin(
        name,
        "e9a1df1e4ed3f6940bc812d05da3bf2f812124bf249f9ba0f0ff930302bfb051",
    );
    coverage(name, 4);
}

#[test]
fn consent_manifest_hash_is_pinned() {
    pin(
        "consent-records-v1",
        "383fc5632149c47abf9e8c3c7f0e6e8ea8b23b7a0525d57644e196e57dd894aa",
    );
}

#[test]
fn vault_access_upstream_manifest_and_readme_are_pinned() {
    let name = "vault-access-approval-vectors-v1";
    pin(
        name,
        "30711d4b11afed4cb6cb6d3940b16600c7525013a7edbeb66486439d370be817",
    );
    // The upstream SHA256SUMS covers the three JSON files, but not its README.
    let root = corpus(name);
    assert_eq!(
        sha256(&fs::read(root.join("README.md")).unwrap()),
        "6f6cb72edd9804098480d847e9a3b2711750b91139780faf050684ff08a70124"
    );
    let manifest = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    for (digest, file) in manifest.lines().map(|line| line.split_once("  ").unwrap()) {
        assert_eq!(
            sha256(&fs::read(root.join(file)).unwrap()),
            digest,
            "{file}"
        );
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 5);
}

#[test]
fn vault_access_served_manifest_covers_exact_bytes() {
    let name = "vault-access-cards-served-v1";
    pin(
        name,
        "33c44b4b901f994a8cd40dc6d397b6074df4fdb36f9d43e33332bc07345d17fa",
    );
    coverage(name, 44);
}

#[test]
fn vault_recovery_passkey_served_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "vault-recovery-passkey-served-v1";
    pin(
        name,
        "ffda64a009fff9dfd930375f6016f31ac4b4b985b3f5a75434f567b68ed8e28c",
    );
    coverage(name, 55);
}

#[test]
fn vault_recovery_passkey_served_v1_1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "vault-recovery-passkey-served-v1.1";
    pin(
        name,
        "3bf235628527dbc45ace9cb8c4c2500f3daccc5c10d7c4344b41991cdbacd39f",
    );
    coverage(name, 33);
}

#[test]
fn desktop_vault_cards_manifest_covers_exact_bytes() {
    let name = "desktop-vault-cards-v1";
    pin(
        name,
        "511fcdb8caeeef2d83f43360f27241678414478fdf2c2cc423acf5869e44c781",
    );
    coverage(name, 11);
}

#[test]
fn desktop_paired_vault_cards_manifest_covers_exact_bytes() {
    let name = "desktop-paired-vault-cards-v1";
    pin(
        name,
        "beaf7c8ac24305ca124c1fa809c1af9d1b35287c75b7a8fe8eda435dfcb7f587",
    );
    coverage(name, 66);
}

#[test]
fn astrocyte_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-astrocyte-v1";
    pin(
        name,
        "4e8216abee58750c9720a3f1a842f79d8716695ad3ea8a6e7cbcd241bc4c0c33",
    );
    coverage(name, 41);
}

#[test]
fn engram_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-engram-v1";
    pin(
        name,
        "88bfdaa7df0707eaa4b0442cdddfec2c56727e906b1857fe332e9ff987c266bb",
    );
    coverage(name, 62);
}

#[test]
fn prefrontal_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-prefrontal-v1";
    pin(
        name,
        "828247aff090c354d7892bdda92ffd8e327845f776a88a4165bc5f4de12490a7",
    );
    coverage(name, 86);
}

#[test]
fn permissions_installed_module_manifest_covers_exact_bytes() {
    let name = "permissions-installed-module-v1";
    pin(
        name,
        "ff750b8c6bd41c0f6b8355029941aad93cacb42c0f8ce0f82d8d8877fa8036d1",
    );
    coverage(name, 6);
}

#[test]
fn permissions_linked_rows_manifest_covers_exact_bytes() {
    let name = "permissions-linked-rows-v1";
    pin(
        name,
        "9797915a8847d0baedfdc55ab767a64ea1ebc20107fc2b590b0731ed907cdba8",
    );
    coverage(name, 15);
}

#[test]
fn astrocyte_media_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-astrocyte-media-v1";
    pin(
        name,
        "e8eab1b7455115c989073909547f021f1f48ad3ffd337aee15b5c4c9731546a2",
    );
    coverage(name, 117);
}

#[test]
fn astrocyte_media_v1_1_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-astrocyte-media-v1.1";
    pin(
        name,
        "0846c4b20dfefc97a1621372d16eca37c4f216d56dd0982973a2c28f41ca54c9",
    );
    coverage(name, 171);
}

#[test]
fn astrocyte_media_v1_2_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-astrocyte-media-v1.2";
    pin(
        name,
        "528cf9bb854d7fec90f4b054a85cdf32051fec28ae5608f5c193f898ea74c577",
    );
    coverage(name, 202);
}

#[test]
fn astrocyte_media_v1_3_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-astrocyte-media-v1.3";
    pin(
        name,
        "5e0d3a167b9ac3c713dd9d2d97c84cc9526dec6baef341e046f9ae582a8790e8",
    );
    coverage(name, 202);
}

#[test]
fn astrocyte_card_wait_requester_manifest_covers_exact_bytes() {
    let name = "consent-requester-astrocyte-card-wait-v1";
    pin(
        name,
        "a7490608869b236eb0d118b14b7baf8cd3f4433d3a59aa934c6c81d5c0f714c0",
    );
    coverage(name, 24);
}

#[test]
fn awaited_work_media_manifest_covers_exact_bytes() {
    let name = "awaited-work-media-v1";
    pin(
        name,
        "039ad48e7713580481bc262922fe835d1a22c093caed1a2103d81556969dd5fa",
    );
    coverage(name, 9);
}

#[test]
fn awaited_work_media_v1_1_manifest_covers_exact_bytes() {
    let name = "awaited-work-media-v1.1";
    pin(
        name,
        "ec05b73a89d215b9dc8569437463b7778ee24aabd2776d0eb3ecc9890bb73539",
    );
    coverage(name, 9);
}

#[test]
fn answer_any_device_manifest_covers_exact_bytes() {
    let name = "answer-any-device-v1";
    pin(
        name,
        "b5cf4719ab6ef62034f4564c5d1a504944007d02f40b599edf40c5005c18feab",
    );
    coverage(name, 29);
}

#[test]
fn transient_preview_manifest_covers_exact_bytes() {
    let name = "transient-preview-v1";
    pin(
        name,
        "59fae93d9f29828f0adc2a463eca889a51d02e64a22443b5a887a106a69437f9",
    );
    coverage(name, 13);
}

#[test]
fn transient_preview_once_manifest_covers_exact_bytes() {
    let name = "transient-preview-once-v1";
    pin(
        name,
        "9fe9f1bc28e24e33d58208fb9a384e3b2d157044564166377c5d2255e9ef91a4",
    );
    coverage(name, 6);
}

#[test]
fn option_grant_manifest_covers_exact_bytes() {
    let name = "option-grant-v1";
    pin(
        name,
        "e92450f63de448bbed64205f68f6580848ebf4625d4a42ead296c6621d252002",
    );
    coverage(name, 7);
}

#[test]
fn permissions_sign_manifest_covers_exact_bytes() {
    let name = "permissions-sign-v1";
    pin(
        name,
        "af0eb6ee4a89977105fb9ce0a31edbd1abd9db5a91c67e72980e454a4a500b4d",
    );
    coverage(name, 5);
}

#[test]
fn option_presence_manifest_covers_exact_bytes() {
    let name = "option-presence-v1";
    pin(
        name,
        "7799f98f2c62aa7711ecdf9fee35258a33960a870d01f76f2499f5db1d520089",
    );
    coverage(name, 6);
}

#[test]
fn card_check_setting_manifest_covers_exact_bytes() {
    let name = "card-check-setting-v1";
    pin(
        name,
        "898aebfb6fef727ec7007900552fecf366ff5cf6cf419c5b5150b5d91153ae30",
    );
    coverage(name, 9);
}

#[test]
fn consent_sign_in_manifest_covers_exact_bytes() {
    let name = "consent-sign-in-v1";
    pin(
        name,
        "d600fb37fae6812bdc850ef4ca6060214919464a902236091a9b40eb432255d7",
    );
    coverage(name, 8);
}

#[test]
fn consent_sign_in_v2_manifest_covers_exact_bytes() {
    let name = "consent-sign-in-v2";
    pin(
        name,
        "40e366a75d8ad6459b94b2673cc2b90ccd1efa06892caf4e73b5d9ba392f86a8",
    );
    coverage(name, 6);
}

#[test]
fn consent_sign_in_asked_by_manifest_covers_exact_bytes() {
    let name = "consent-sign-in-asked-by-v1";
    pin(
        name,
        "efb167046d203aa1bea6ae2405920b4dbacf73fc3d1e7fd56b939f110629ed51",
    );
    coverage(name, 5);
}

#[test]
fn desktop_answers_requester_manifest_covers_exact_bytes() {
    let name = "desktop-answers-requester-v1";
    pin(
        name,
        "180762871df6d32a4b75f08c76575f11eae9a21471569d2acc05e648f994bea6",
    );
    coverage(name, 13);
}

#[test]
fn phone_ordinary_cards_manifest_covers_exact_bytes() {
    let name = "phone-ordinary-cards-v1";
    pin(
        name,
        "c11f069d92e950b050ab3c129b0b19bcc2a89e29d1f8dbeb81a8819c27d3b1ae",
    );
    coverage(name, 7);
}

#[test]
fn answer_history_manifest_covers_exact_bytes() {
    let name = "answer-history-v1";
    pin(
        name,
        "ac85c17558171b3e0a9e73ee94635f1fa728f248c8d100eb1c039475ce9078f4",
    );
    coverage(name, 8);
}

#[test]
fn answer_history_words_manifest_covers_exact_bytes() {
    let name = "answer-history-words-v1";
    pin(
        name,
        "889a3c80d61a785af5d84f85ec4a895c9c0f6f840944239fb10150ab020e388f",
    );
    coverage(name, 8);
}

#[test]
fn history_words_related_manifests_cover_exact_bytes() {
    let causes = "causes-cingulate-v1";
    pin(
        causes,
        "5747caa5dfd8694ddc656c43439ee72f0c192a7e64c7e7d3980ba3960c628bdd",
    );
    coverage(causes, 17);
}

#[test]
fn history_report_manifests_cover_exact_bytes() {
    let given = "history-given-v1";
    pin(
        given,
        "ea311030a9dfcfba963195c352ecdd22f81baf74294febc061d3059d7ecf8ec3",
    );
    coverage(given, 10);
    let removed = "history-removals-v1";
    pin(
        removed,
        "43543eb8faee5b3450cdbe2c0092b9e39c49e02701d9df4fc2ea864bed5b27c7",
    );
    coverage(removed, 10);
}

#[test]
fn recovery_transfer_served_manifest_covers_exact_bytes() {
    let name = "vault-recovery-transfer-served-v1";
    pin(
        name,
        "ef7feb8809408c207c491f7bb5e9dd0db196760f61cc9d780edd4ddcdfe7211e",
    );
    coverage(name, 8);
}

#[test]
fn recovery_transfer_owner_manifest_covers_exact_bytes() {
    let name = "vault-recovery-transfer-owner-v1";
    pin(
        name,
        "f921754a73fa0991bd197fd285bacd6f753ab3abaeba20454708dab60fc24081",
    );
    coverage(name, 3);
}

#[test]
fn config_plan_authors_manifest_covers_exact_bytes() {
    let settings = "config-plan-authors-v1";
    pin(
        settings,
        "e051a3048db2c40f153559f9b7fc233e95f3d2aaa240b9325abf0d36cf321df5",
    );
    coverage(settings, 10);
}

#[test]
fn config_plan_filed_manifest_covers_exact_bytes() {
    let name = "config-plan-filed-v1";
    pin(
        name,
        "0b68a22086b58dee6cc58f1d581ee40863d661a6acebfe5d215c9b432dc4090f",
    );
    coverage(name, 8);
}

#[test]
fn consent_app_features_manifest_covers_exact_bytes() {
    let name = "consent-app-features-v1";
    pin(
        name,
        "5e32e93fc7b34903858a9ac30141066c8e92c6ad2c4378b0fce4e9b7fdc43393",
    );
    coverage(name, 6);
}

#[test]
fn served_time_manifest_covers_exact_bytes() {
    let name = "served-time-v1";
    pin(
        name,
        "b68d6163b2d6ca806bab4d4bdd7a7f44837a6a64bfe445d6093356a05bae6842",
    );
    coverage(name, 3);
}

#[test]
fn windows_paths_manifest_covers_exact_bytes() {
    let name = "windows-paths-v1";
    pin(
        name,
        "55179c41ddbc72e8413abbef66771ca607b87f7c453848f5c4358ed569850d6a",
    );
    coverage(name, 7);
}

#[test]
fn secret_rule_port_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-rule-port-v1";
    pin(
        name,
        "4fd447fcbff75e9ac42d8dbf44315298dab7101432f5f159d00a81e028b58d8e",
    );
    coverage(name, 4);
}

#[test]
fn secret_hour_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-hour-v1";
    pin(
        name,
        "567df8f51be7614200edc6177d74747b46215e6b43bdc92d22d56dec297c799d",
    );
    coverage(name, 2);
}

#[test]
fn secret_program_input_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-program-input-v1";
    pin(
        name,
        "9d1494b7b2e29418829b2b764e1090f4817472f7cded48915aaae29ac6cd724d",
    );
    coverage(name, 4);
}

#[test]
fn folder_choice_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "folder-choice-v1";
    pin(
        name,
        "37673808465d79cb92614634ea5a86872fffeb778fcf0d4d3a6dfbe297fe2d17",
    );
    coverage(name, 4);
}

#[test]
fn consent_awaits_execution_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "consent-awaits-execution-v1";
    pin(
        name,
        "1716f9c12452c4e260f875160d8536d7a7bd642776f5bc876ee8add6643a4e49",
    );
    coverage(name, 2);
}

#[test]
fn consent_person_stopped_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "consent-person-stopped-v1";
    pin(
        name,
        "dfe0557126ec5df179cfaa0cdcfc72b77074f45bd678f3052bf347ababc8f6a0",
    );
    coverage(name, 2);
}

#[test]
fn grant_hour_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-hour-v1";
    pin(
        name,
        "ed236949b7c948897ce0ec26c871ddacc173a178188320494b480265e9ada983",
    );
    coverage(name, 8);
}

#[test]
fn secret_sign_in_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "secret-sign-in-v1";
    pin(
        name,
        "fcb22081a009aaf963c64827fd0d39547a103b49dec90cbee9a6de5eb7e51eea",
    );
    coverage(name, 4);
}

#[test]
fn vault_statements_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "vault-statements-v1";
    pin(
        name,
        "2d254312ded6cffba41d7407f59a3bb64b38bd00c26eabb6ad1ea5a058a622d8",
    );
    coverage(name, 4);
}

#[test]
fn recovery_transfer_statements_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "vault-recovery-transfer-statements-v1";
    pin(
        name,
        "8154dee8611b7374b0818fd35a0108028f3527af43b6524a4187f56a40390872",
    );
    coverage(name, 5);
}

#[test]
fn email_send_v1_3_recording_matches_its_checksum() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inputs/email-send-v1.3");
    pin_at(
        &input,
        "aba193dff1e6aeaf7f4927026ef65e7751a098314eeb8c4f3fc25943eda07133",
    );
    coverage_at(&input, 1, &[]);
}

#[test]
fn email_send_v1_4_recording_matches_its_checksum() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inputs/email-send-v1.4");
    pin_at(
        &input,
        "ddbd37b570eeaa06b831194ebe30aec6d76f51db667c4ed532b58aeb88901573",
    );
    coverage_at(&input, 2, &[]);
}

#[test]
fn gmail_send_card_manifest_covers_exact_bytes() {
    let name = "gmail-send-card-served-v1";
    pin(
        name,
        "e4dc8902f982ca662060e1207b596f289f093fcbe1e3fe55534dca7afaa02748",
    );
    coverage(name, 23);
}

#[test]
fn gmail_send_card_v2_manifest_covers_exact_bytes() {
    let name = "gmail-send-card-served-v2";
    pin(
        name,
        "c47332db76082bd70045ff18e1c2c9e63430dac3d6a82e5fe835b681d81b5250",
    );
    coverage(name, 35);
}

#[test]
fn apple_mail_send_card_manifest_covers_exact_bytes() {
    let name = "apple-mail-send-card-served-v1";
    pin(
        name,
        "cd2381a1572a52500be57007eba8109ef83ca102761138f30fd7afc71a6d74e3",
    );
    coverage(name, 11);
}

#[test]
fn answer_uptime_manifest_covers_exact_bytes() {
    let name = "answer-uptime-v1";
    pin(
        name,
        "1e363e39b3825a1a3db9193a2121ee83df9c9775964de38712258f7a23e77103",
    );
    coverage(name, 61);
}

#[test]
fn danger_option_group_manifest_hash_is_pinned() {
    pin(
        "danger-option-group-v1",
        "098538145d4bf3907dfdb782a0b834e1347bb11007ac2f65af86080504ddcd34",
    );
}

#[test]
fn permissions_manifest_hash_is_pinned() {
    pin(
        "permissions-v1",
        "3c674ba85f509b1ee67019f083238688fbd4ba1c4a55d0a24f23a01fe4bd7378",
    );
}

#[test]
fn danger_option_group_manifest_covers_exact_bytes() {
    coverage("danger-option-group-v1", 31);
}

#[test]
fn consent_outcomes_refs_manifest_covers_exact_bytes() {
    pin(
        "consent-outcomes-refs-v1",
        "8d3d511c8e95607619e224d290d409717a2bd1d37a60ec292c74537c844426e8",
    );
    coverage("consent-outcomes-refs-v1", 41);
}

#[test]
fn permissions_manifest_covers_exact_bytes() {
    coverage("permissions-v1", 148);
}

#[test]
fn cerebellum_agent_permission_manifest_hash_is_pinned() {
    pin(
        "cerebellum-agent-permission-v1",
        "58424218330c8b6ebe4ea3088345cf806ca74e432c2fc63ce546d99e0c95b3ef",
    );
}

fn collect_corpus_files(root: &Path, directory: &Path, files: &mut BTreeSet<String>) {
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_corpus_files(root, &path, files);
        } else {
            assert!(entry.file_type().unwrap().is_file());
            files.insert(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
}

#[test]
fn cerebellum_agent_permission_manifest_covers_exact_bytes() {
    let root = corpus("cerebellum-agent-permission-v1");
    let manifest = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut listed = BTreeSet::new();
    for line in manifest.lines().filter(|line| !line.is_empty()) {
        let (digest, path) = line.split_once("  ").unwrap();
        let relative = Path::new(path);
        assert!(relative
            .components()
            .all(|component| matches!(component, Component::Normal(_))));
        assert_ne!(path, "SHA256SUMS");
        assert!(listed.insert(path.to_owned()), "duplicate path {path}");
        assert_eq!(
            sha256(&fs::read(root.join(relative)).unwrap()),
            digest,
            "cerebellum-agent-permission-v1/{path}"
        );
    }

    let mut actual = BTreeSet::new();
    collect_corpus_files(&root, &root, &mut actual);
    actual.remove("SHA256SUMS");
    assert_eq!(listed.len(), 15);
    assert_eq!(
        actual, listed,
        "manifest must cover every file except itself"
    );
}

#[test]
fn records_manifest_covers_exact_bytes() {
    coverage("elicitation-records-v1", 7);
}

#[test]
fn requester_manifest_covers_exact_bytes() {
    coverage("elicitation-requester-v1", 18);
}

#[test]
fn consent_manifest_covers_exact_bytes() {
    coverage("consent-records-v1", 6);
}

#[test]
fn requester_source_sha_table_pins_json_bytes_and_scenario_order() {
    let readme = fs::read_to_string(corpus("elicitation-requester-v1").join("README.md")).unwrap();
    let mut files = Vec::new();
    for line in readme
        .lines()
        .filter(|line| line.starts_with("| `") && line.contains(".json` | `"))
    {
        let columns: Vec<&str> = line.split('`').collect();
        let (file, digest) = (columns[1], columns[3]);
        assert_eq!(
            sha256(&fs::read(corpus("elicitation-requester-v1").join(file)).unwrap()),
            digest,
            "{file}"
        );
        files.push(file);
    }
    assert_eq!(files, REQUESTER_ORDER);
}

#[test]
fn fleet_setting_list_manifest_covers_exact_bytes() {
    let name = "fleet-setting-list-v1";
    pin(
        name,
        "bb532f1619f6657c0ec78445d059fb304dd0c856f540d499b45b59b18d15d289",
    );
    coverage(name, 2);
}

#[test]
fn fleet_setting_publish_v1_1_manifest_covers_exact_bytes() {
    let name = "fleet-setting-publish-v1.1";
    pin(
        name,
        "cbae0a27c431b4f7d9841c3f864d1d3f5a9329c16c5e625a434edcebbf2b84f8",
    );
    coverage(name, 3);
}

#[test]
fn fleet_setting_publish_v1_2_manifest_covers_exact_bytes() {
    let name = "fleet-setting-publish-v1.2";
    pin(
        name,
        "1bb64cf9a951ca189d0dd0d7ade813538736e27545b758791bd21580da62e24b",
    );
    coverage(name, 3);
}

#[test]
fn fleet_setting_publish_v1_3_manifest_covers_exact_bytes() {
    let name = "fleet-setting-publish-v1.3";
    pin(
        name,
        "3f0e1e45784bc5a656e1768b9083f4d10e0b29228cd552bfd0cb46ac9dc4eb65",
    );
    coverage(name, 3);
}

#[test]
fn fleet_setting_publish_v1_3_daemon_records_match_plan_and_are_low_s() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::Signature;
    use serde_json::Value;

    let vectors: Value = serde_json::from_slice(
        &fs::read(corpus("fleet-setting-publish-v1.3").join("cases.json")).unwrap(),
    )
    .unwrap();
    let old: Value = serde_json::from_slice(
        &fs::read(corpus("fleet-setting-publish-v1.2").join("cases.json")).unwrap(),
    )
    .unwrap();
    let plan: Value = serde_json::from_str(include_str!(
        "../../../ck-cingulate/tests/fixtures/subc-fleet-settings-v1/fleet-plan.json"
    ))
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    assert_eq!(&cases[..13], &old["cases"].as_array().unwrap()[..13]);
    let expected = URL_SAFE_NO_PAD
        .decode(plan["reply"]["record_b64url"].as_str().unwrap())
        .unwrap();
    for (case, name) in cases[13..].iter().zip([
        "daemon-plan-published",
        "daemon-plan-identical-retry",
        "daemon-plan-stale",
    ]) {
        assert_eq!(case["name"], name);
        let params = &case["request"]["params"];
        let record = URL_SAFE_NO_PAD
            .decode(params["record_b64url"].as_str().unwrap())
            .unwrap();
        assert_eq!(record, expected, "{name}");
        let record_json: Value = serde_json::from_slice(&record).unwrap();
        assert_eq!(record_json["issuer"], "subc", "{name}");
        let der = URL_SAFE_NO_PAD
            .decode(params["signature_b64url"].as_str().unwrap())
            .unwrap();
        let signature = Signature::from_der(&der).unwrap();
        assert!(
            signature.normalize_s().is_none(),
            "{name} signature is high-S"
        );
    }
}

#[test]
fn grant_card_batch_v2_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-card-batch-v2";
    pin(
        name,
        "0a46317bb028ad668ce44a95999c97c5d198c596a46e15a1ed1aeee9ce85a854",
    );
    coverage(name, 10);
}

#[test]
fn flow_install_grants_v2_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "flow-install-grants-v2";
    pin(
        name,
        "28deec6eaa86fa2fd365da5dc1cced9257a6de1aa6a3a6bb7c150c2d0853e6a8",
    );
    coverage(name, 12);
}

#[test]
fn grant_places_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "grant-places-v1";
    pin(
        name,
        "e37495f3fbe51083237ef0bb086ad62cd79be9e54cf31cdb0dd5ac0a59798b3d",
    );
    coverage(name, 3);
}

#[test]
fn deny_payload_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "deny-payload-v1";
    pin(
        name,
        "d1744caa75e389ba18fc4ada0c387c7380b802656f7d1e4c115d4fb37a3cc7da",
    );
    coverage(name, 4);
}

#[test]
fn deny_words_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "deny-words-v1";
    pin(
        name,
        "341a25a80a0923cd4e6c0f9c2c5ecedcedf24ca0108a6ec03a611868b97db9a2",
    );
    coverage(name, 2);
}

#[test]
fn vault_late_answers_v1_manifest_is_pinned_and_covers_exact_bytes() {
    let name = "vault-late-answers-v1";
    pin(
        name,
        "0432efdddcc91531e604e0adaba2f41e806ea17c244455eb09f62c37290d8107",
    );
    coverage(name, 2);
}

#[test]
fn config_plan_texts_manifest_covers_exact_bytes() {
    let name = "config-plan-texts-v1";
    pin(
        name,
        "207e0cadfd6b9d6c2bf626b1b8e9ed86d27019a59eaebdde443068e21d72bc89",
    );
    coverage(name, 6);
}
