# Fleet secret-use statement samples v1

## Statement contract (next)

Here `(next)` marks the approved contract for the next release, whose version
number is not yet assigned.

These files record synthetic fleet statements through Cingulate's real filing,
operator-read and answer handlers. The signatures use a synthetic P-256 key
that no real vault trusts. Each filing refusal uses a fresh scratch store and
leaves no card.

The accepted agent-secret statement is `ck-secret-use-statement/v4`, with the v3
extended API-key shape. The accepted local-program statement is
`ck-secret-local-use-statement/v2`, with the local v1 shape. Both add
`mode: "fleet"`, omit `asking_member_id`, and name the issuing vault as
`member_id: "fed-computer:<32 lowercase hex>"`.

Readers declare `clientFeatures: ["secret-use-approval",
"secret-use-envelope"]`. The served `secretUse.computer` is resolved through
Connected Devices exactly like grant-card computer names. The v4 example names
`Study computer`; the local v2 example uses an unlisted machine id and falls back
to `Unknown computer ‹33333333›`.

## Files

- `v4-filing.json`, `v4-get.json`, `local-v2-filing.json` and
  `local-v2-get.json`: accepted filings and their served computer names.
- `v4-answer.json` and `local-v2-answer.json`: paired answers for agent-secret
  `session` and local sudo `once`; both use the consent-key fingerprint and
  exact duration-based expiry. The corresponding `*-requester-get.json` files
  return the signed bytes.
- `v4-filing-refusals.json` and `local-v2-filing-refusals.json`: missing `mode`,
  present `asking_member_id`, and malformed `member_id` cases for each version.
- `older-reader-list.json`, `older-reader-get.json` and
  `older-reader-answer.json`: a reader without `secret-use-envelope` gets an
  empty list, `elicitation_not_found`, and
  `elicitation_secret_use_envelope_required`, respectively. Its answer does not
  settle the card.

Regenerate all JSON files, or append `--check` to compare without writing:

```sh
cargo run --locked -p cingulate-vectors --example generate_secret_use_fleet_statement_vectors
cargo run --locked -p cingulate-vectors --example generate_secret_use_fleet_statement_vectors -- --check
```

`SHA256SUMS` covers `README.md` and every generated JSON file, in filename order;
it does not cover itself. Do not edit generated records by hand.
