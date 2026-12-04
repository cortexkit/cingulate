# Desktop vault cards v1

These samples show what Cingulate serves to the daemon-trusted Alfonso
desktop. The route is unscoped and not federated. The desktop declares
`secret-use-approval` and `manifest-binding-approval` to see these cards.
A plain direct caller declaring the same features does not see either card.

For Allow, the desktop first calls the vault: `secret.approve` with
`card_ref` set to the card's elicitation id, or `manifest.approve` with only
`envelope_b64url` (its envelope binds the proposal; it takes no `card_ref`). The
vault decides whether this is its home computer, whether desktop approval
is enabled in `confirm` mode, and whether the daemon confirmed the person.
Only after that succeeds does the desktop send the answer shown here.
Cingulate records the choice; it does not grant vault access. Decline
needs no vault call.

Desktop answers carry only the elicitation id, `choiceId` and
`clientFeatures`. Cingulate refuses an answer carrying an extra member
and still refuses desktop answers on broker-action cards. Notices still
say `phone_only: true`: the phone is the fallback when the vault will not
accept an Allow from the desktop.

Each `*-request.json` is the request envelope. Each `*-reply.json` is the
handler's result envelope. Each `*-refusal.json` is the transport error
rendered as `{"code","message"}`. The sample data is invented and the test
uses a scratch store.

Check every byte (including `SHA256SUMS`, which covers every other file):

```sh
cargo test -p cingulate-vectors --locked --test desktop_vault_cards
```

To regenerate, prefix that command with `CK_EMIT_DESKTOP_VAULT_CARDS_VECTORS=1`.
