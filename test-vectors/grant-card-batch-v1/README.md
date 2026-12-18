# Grant-card batch v1

`cases.json` records the real Approvals handlers with five synthetic canonical
records minted by `cingulate-grant`. The shared decision renders agent and
automation rows on different sets of computers. Approval sends signatures in
reverse filing order to show that they bind by grant ID; requester get, await
and answers all return containers in filing order.

The cases include approve, decline, missing, extra and malformed signatures,
filing refusals (including each aggregate bound), and readers missing required
features. The generator also forces a later outbox row to fail and asserts the
earlier rows and answer roll back. Fleet delivery is separate from the answer
transaction. The examples do not assert that a device can sign the batch with
one native prompt.

Regenerate from the worktree root:

```sh
cargo run -p cingulate-vectors --example generate_grant_card_batch_vectors --locked
cargo run -p cingulate-vectors --example generate_grant_card_batch_vectors --locked -- --check
```
