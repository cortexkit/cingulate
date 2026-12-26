# Secret-use signed-statement answer samples v1

## Answer contract (next)

Here `(next)` marks the approved contract for the next release, whose version
number is not yet assigned.

These files are recorded through Cingulate's real consent handlers with synthetic
statements and canonical `ck-secret-use-envelope/v1` envelopes. Fleet examples
use a synthetic P-256 key; legacy shape tests use a non-cryptographic DER
fixture. Neither is trusted by a real vault.
Each scenario starts with a fresh scratch store and the fixed clock
`1700000000000`.

The signed answer input is top-level `envelope_b64url` and `signature_b64url`,
with `clientFeatures: ["secret-use-approval", "secret-use-envelope"]`. The
operator answer retains both in `secretUseAnswer`; requester get, await and
answers reads expose them as top-level `secret_use_envelope_b64url` and
`secret_use_signature_b64url`. Cingulate checks envelope bytes and statement
bindings, never the signature. Its acceptance is not the vault's acceptance.

## Files

- `filing.json` and `accepted-answer.json`: a signed fleet `once` answer with
  a 64-hex consent-key fingerprint and expiry 600,000 ms from issuance. The
  card is filed by `reserved:claustrum` with the request ID as `dedup_key`.
- `requester-get.json`, `requester-await.json` and `requester-answers.json`:
  the three requester read forms of that answer.
- `legacy-envelope-only-answer.json`: the pre-existing route remains unchanged
  and stores only `envelope_sha256`, not the raw envelope or a signature.
- `refused-wrong-digest.json`: one envelope item's `statement_sha256` is replaced
  with zeros.
- `refused-statement-mismatch.json`: an otherwise valid envelope made for the
  original statement is submitted against a filing whose statement has a
  different secret name.
- `refused-oversize-envelope.json`: the encoded envelope decodes to 16,385 bytes,
  one above the limit.
- `refused-oversize-signature.json`: the signature decodes to 73 bytes, one above
  the limit.
- `refused-malformed-signature.json`: the signature is not a P-256 DER sequence.
- `refused-signature-without-envelope.json`: the paired signature has no envelope
  to cover.
- `older-reader-signed-answer.json`: a reader with only `secret-use-approval`
  cannot use the signed route and the card stays pending.
- `fleet-answer-refusals.json`: fleet envelopes refuse a 32-hex pairing
  fingerprint, uppercase hex, an incorrect `once` or `session` expiry, an `hour`
  that the statement doesn't offer, and the `permanent` duration.

Every invalid-answer refusal leaves its card pending. Each refusal file includes
the filing and the exact answer request/reply needed to replay it.

Regenerate all JSON files, or append `--check` to compare without writing:

```sh
cargo run --locked -p cingulate-vectors --example generate_secret_use_envelope_vectors
cargo run --locked -p cingulate-vectors --example generate_secret_use_envelope_vectors -- --check
```

`SHA256SUMS` covers `README.md` and every generated JSON file, in filename order;
it does not cover itself. Do not edit generated records by hand.

## Changes since the `secret-use-envelope-v1` tag

Tagged `secret-use-envelope-v1.1`. The fixture's `ck-secret-use-statement/v4`
statement now offers only `once` and `session`, because the next release refuses
any other duration in a fleet statement at filing. The answers, refusals and
requester reads are otherwise unchanged.

## Changes since the `secret-use-envelope-v1.1` tag

To be tagged `secret-use-envelope-v1.2`. Only `reserved:claustrum` may file
fleet statements. Re-recorded `filing.json`, `accepted-answer.json`,
`requester-get.json`, `requester-await.json`, `requester-answers.json` and
`fleet-answer-refusals.json` using the vault's route and request ID as
`dedup_key`. The envelope and signature bytes and refusal codes are unchanged.
`SHA256SUMS` records the new bytes and this README.

## Changes since the `secret-use-envelope-v1.2` tag

To be tagged `secret-use-envelope-v1.3`. Re-recorded the fleet filing, signed
answer, requester readbacks, and fleet answer refusals with a federation member
whose fingerprint is distinct from its machine ID. The accepted answer's
`secretUse.computer` now exposes both identities. Envelope validation and the
legacy forwarded-mode samples are unchanged. Regenerated `SHA256SUMS`.
