# Desktop vault cards v1

These samples show what Cingulate serves to the daemon-trusted Alfonso
desktop. The route is unscoped and not federated. The desktop declares
`secret-use-approval` to see the secret-use card.
A plain direct caller declaring the same feature does not see the card.
Both recorded list requests still send `manifest-binding-approval` as installed apps do; Cingulate ignores it.

For Allow, the desktop first calls the vault: `secret.approve` with
`card_ref` set to the card's elicitation id. The
vault decides whether this is its home computer, whether desktop approval
is enabled in `confirm` mode, and whether the daemon confirmed the person.
Only after that succeeds does the desktop send the answer shown here.
Cingulate records the choice; it does not grant vault access. Decline
needs no vault call.

Desktop answers carry only the elicitation id, `choiceId` and
`clientFeatures`. Cingulate refuses an answer carrying an extra member.
The notice about such a card goes to the desktop first if the app there can allow it. The
phone is the fallback when the vault will not accept an Allow from the desktop.

Each `*-request.json` is the request envelope. Each `*-reply.json` is the
handler's result envelope. Each `*-refusal.json` is the transport error
rendered as `{"code","message"}`. The sample data is invented and the test
uses a scratch store.

Check every byte (including `SHA256SUMS`, which covers every other file):

```sh
cargo test -p cingulate-vectors --locked --test desktop_vault_cards
```

To regenerate, prefix that command with `CK_EMIT_DESKTOP_VAULT_CARDS_VECTORS=1`,
then update this corpus's manifest pin in `crates/cingulate-vectors/tests/pins.rs`.
