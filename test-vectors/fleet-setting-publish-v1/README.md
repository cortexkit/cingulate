# Fleet setting publishing served vectors

`cases.json` records requests and responses from the Cingulate handler against
an in-memory fleet records bucket. The requests use fleet-records 0.2 canonical
records and RFC 8785 payloads. Each successful write includes the exact bucket
key and container bytes (shown in unpadded base64url for JSON transport).
The synthetic RSA and DER signatures exercise shape checks; no device would
trust them. The requester route stamps are separate from the request bodies.

Run the cases in order against an empty bucket. The final case simulates an
unreachable bucket. Regenerate with
`cargo run -p cingulate-vectors --example generate_fleet_setting_publish_vectors --locked`.
Pass `-- --check` to compare the live replies and SHA256SUMS to these files.
