# Fleet setting publishing served vectors v1.3

`cases.json` records requests and responses from the Cingulate handler against
an in-memory fleet records bucket. It contains the 13 `fleet-setting-publish-v1`
cases unchanged, plus three cases built from the daemon's real `config.plan`
reply in `crates/ck-cingulate/tests/fixtures/subc-fleet-settings-v1/fleet-plan.json`
(from subconscious tag `config-settings-v1-v1.30`). The `record_b64url` and
`payload_b64url` in those three cases are the daemon's bytes unchanged.

The daemon sample supersedes an existing setting, so the published case seeds
that subject's bucket entry with its predecessor (record id
`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, payload `{"set":11}`) before publishing.
The identical-retry case sends the same bytes again and publishes with no new
revision. The stale case sends the same request when the bucket holds a
different predecessor and is refused as stale.

The test approval key is P-256 with private bytes 32 times `0x07` (test-only,
never a production key). Its SPKI DER is in `test-approval-key-spki.b64url`
(unpadded base64url, trailing newline). The `signer` in the daemon cases is the
SHA-256 hex of the 65-byte uncompressed SEC1 public key (the last 65 bytes of
the SPKI DER). The `signature_b64url` is the deterministic RFC 6979 signature
over `cortexkit_fleet_records::signing_input(record, signer)`, DER-encoded in
low-S form as the contract requires. To check: base64url-decode the SPKI DER,
extract the SEC1 point, hash it for the signer fingerprint, rebuild the signing
input from the record and signer, and verify the DER signature with the P-256
public key. The generator asserts the emitted S is low, so a high-S signature
fails the build instead of landing in the vectors.

Do not use `fleet-setting-publish-v1.1` for new integrations: its three
daemon-plan `signature_b64url` values are high-S (S above half the curve order)
and the desktop verifier refuses them. v1.2 carries the same 16 cases with
low-S signatures; the v1 cases are byte-identical because they use synthetic
RSA/DER shape-check signatures that carry no real S value.

Compared with v1.2, `cases.json` changes its tag and the three daemon-plan
cases: their signed records now have issuer field `issuer: "subc"`, changing
the record bytes, signatures and published container. The 13 hand-built cases
and `test-approval-key-spki.b64url` are unchanged. `README.md` and `SHA256SUMS`
change to describe and pin the new corpus.

Run the cases in order against an empty bucket. The v1 cases use one subject
key and the daemon cases use another, so they do not interfere. Regenerate with
`cargo run -p cingulate-vectors --example generate_fleet_setting_publish_vectors --locked`.
Pass `-- --check` to compare the live replies and SHA256SUMS to these files.
