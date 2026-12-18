# Grant-card batch v1

`cases.json` records real Approvals handler exchanges using synthetic canonical
records minted by `cingulate-grant`. To keep existing permissions when switching
to secrets on every computer, `claustrum` files five
`keep_existing` records: two agent secrets (one head-only and one covering its
workers), two flow secrets on different computers, and a flow credential with
HTTP methods. In `approved`, the paired phone lists and opens the card, receives it on watch,
and approves with one P-256 signature per record. The requester reads the five
containers in filing order through get, await and answers.

The vault switch has no bot rows: both the outer and every inner title are
“Keep these permissions?”. The bot-only title is covered by the single-record
[`grant-card-v2`](../grant-card-v2/README.md) keep-existing example.

The phone sends signatures in reverse filing order to show that they bind by
grant ID; requester reads still return containers in filing order.

The cases include approve, decline, missing, extra and malformed signatures,
filing refusals (including each aggregate bound), and readers missing required
features. The generator also forces a later outbox row to fail and asserts the
earlier rows and answer roll back. Fleet delivery is separate from the answer
transaction. The device asks for one check per record; if any check is
cancelled, it sends nothing to Approvals.

Each approval example lists its signer fingerprint and synthetic public key in
sample metadata, not inside `grantSignatures`. The phone examples use P-256
with an uncompressed SEC1 key and DER signatures. The paired Desktop example
uses a deterministically generated RSA-2048 key (DER SPKI) and raw 256-byte
RSA signatures.

## Changes since the `grant-card-batch-v1` tag

- The flow credential record, and the credential rows of the oversized
  entries in the aggregate byte bound refusal, sign the `destination` that
  `cingulate-grant` 0.4.0 requires on an automation's credential
  (`agent_api_key`: `api.appstoreconnect.apple.com`, path prefix `/v1`,
  location `authorization_bearer`). Its card renders `subject.destination`
  and `subject.destination_line`. Row keys are unchanged; the payload digests
  and signatures that cover these records are new.
- `SHA256SUMS` records the new vector and README digests.

Regenerate from the worktree root:

```sh
cargo run -p cingulate-vectors --example generate_grant_card_batch_vectors --locked
cargo run -p cingulate-vectors --example generate_grant_card_batch_vectors --locked -- --check
```
