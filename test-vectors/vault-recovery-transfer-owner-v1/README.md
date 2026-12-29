# Recovery key for another computer: how the vault finds its card again

Requests and replies from the Approvals handler for a vault that filed a card and lost the
reply. The vault, the computers and the keys are invented; the statement and its signature
come from [`vault-recovery-transfer-statements-v1`](../vault-recovery-transfer-statements-v1/README.md),
and what the apps see is in [`vault-recovery-transfer-served-v1`](../vault-recovery-transfer-served-v1/README.md).

Both files file the card for Alfonso on the giving computer alone: `eligible_devices` is an
empty list, never left out, beside `local_desktop: true`. Each reads the card with
`consent.get {"dedup_key": "<request_id>"}` three times: before it is filed
(`elicitation_not_found`), while it waits, and after the answer.

- `lost-reply-allowed.json`: the read after the yes carries the envelope, its signature and
  `answered_route`.
- `lost-reply-declined.json`: the read after the decline has `answered_route` and neither
  envelope nor signature.

`elicitation_not_found` doesn't prove that nothing was filed: a card is kept for 24 hours
after its end, and it is gone earlier if the person deletes the history.

Check or regenerate from the repository root:

```sh
cargo run --locked -p cingulate-vectors --example generate_vault_recovery_transfer_owner_vectors -- --check
```

Omit `-- --check` to regenerate the JSON and its checksums.
