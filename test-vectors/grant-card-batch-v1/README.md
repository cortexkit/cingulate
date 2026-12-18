# Grant-card batch v1

`cases.json` records the real Approvals handlers with five synthetic canonical
records minted by `cingulate-grant`. The shared decision renders agent and
automation rows on different sets of computers. The mixed batch uses “Keep
these permissions?” even though its first record contains only bot subjects.
Approval sends signatures in
reverse filing order to show that they bind by grant ID; requester get, await
and answers all return containers in filing order.

The cases include approve, decline, missing, extra and malformed signatures,
filing refusals (including each aggregate bound), and readers missing required
features. The generator also forces a later outbox row to fail and asserts the
earlier rows and answer roll back. Fleet delivery is separate from the answer
transaction. The device asks for one check per record; if any check is
cancelled, it sends nothing to Approvals.

Each approval example lists its signer fingerprint and synthetic public key in
sample metadata, not inside `grantSignatures`. The phone example uses P-256
with an uncompressed SEC1 key and DER signatures. The paired Desktop example
uses a deterministically generated RSA-2048 key (DER SPKI) and raw 256-byte
RSA signatures.

Regenerate from the worktree root:

```sh
cargo run -p cingulate-vectors --example generate_grant_card_batch_vectors --locked
cargo run -p cingulate-vectors --example generate_grant_card_batch_vectors --locked -- --check
```
