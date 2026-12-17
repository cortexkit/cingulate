# Vault recovery passkey cards served by Cingulate, v1.1

These files record the real `ck-cingulate` handlers after the trusted local
Alfonso Desktop gained read and answer access to `vault_recovery_passkey`
cards. All identities and recovery material are test-only. Every independent
scenario starts with an empty scratch store and the clock at the statement's
`issued_at_ms`, `1800000000000` ms. The local Desktop route is an unscoped,
non-federated `direct` route stamped `operator_app: alfonso-desktop` by the
daemon. The paired phone is stamped as a production build. The paired Desktop
uses `fed-app:22222222222222222222222222222222`.

| Files | Exact contents |
|---|---|
| `card.filing.json` | The `consent.request` params copied byte for byte from v1. The statement requires no presence check. |
| `recovery-passkey-filing-request.json` | The complete `consent.request` envelope containing those exact params. |
| `recovery-passkey-filing-reply.json` | `{"result":{"elicitation_id":"el_1"}}`, the handler's filing reply. |
| `desktop-list-request.json` | Local Desktop `consent.list_pending` params declaring `clientFeatures: ["vault-recovery-passkey"]`. |
| `desktop-list-reply.json` | A `result` frame whose pending `records` contain the card. |
| `desktop-get-request.json` | Local Desktop `consent.get` params with the card ID and feature. |
| `desktop-get-reply.json` | A `result` frame containing the pending card and its `vaultRecoveryPasskey.statement_b64url`. |
| `desktop-watch-created.json` | The local Desktop watch's `changed` item, with the same pending card in `card` and its cursor. |
| `answer-desktop-{allow,decline}-request.json` | Separate local Desktop Allow and Decline calls. Params are exactly `elicitationId`, `choiceId` and `clientFeatures`; there is no file, envelope, signature or presence field. |
| `answer-desktop-{allow,decline}-reply.json` | Separate `result` frames with `ok: true`, `alreadyAnswered: false` and the answered card. Each records `answeredSurface: "operator_app"` and omits `answeredDevice`. |
| `answer-phone-{allow,decline}-request.json` | The same choice-only answers on the paired production phone, on independent filings. |
| `answer-phone-{allow,decline}-reply.json` | The phone's successful `result` frames; `answeredDevice` is `11111111111111111111111111111111` and `answeredSurface` is absent. |
| `answer-paired-desktop-{allow,decline}-request.json` | The same choice-only answers on the paired Desktop, on independent filings. |
| `answer-paired-desktop-{allow,decline}-reply.json` | The paired Desktop's successful `result` frames; `answeredDevice` is `22222222222222222222222222222222` and `answeredSurface` is absent. |
| `answer-desktop-after-expired-allow-{request,reply}.json` | A local Desktop Allow attempted at the deadline. The request is choice-only; the reply is the transport refusal `{"code":"elicitation_expired","message":"elicitation_expired: vault_recovery_passkey.expires_at_ms has passed"}`. |
| `requester-withdraw-{request,reply}.json` | The vault's `consent.withdraw` call for another pending filing and its `result` frame showing `state: "withdrawn"`. |
| `answer-desktop-after-withdrawn-allow-{request,reply}.json` | A local Desktop Allow after that withdrawal. Its `result` is `{"ok":false,"code":"conflict","elicitation":<withdrawn card>}`; this is a normal result frame, not a transport refusal. |
| `desktop-no-feature-list-{request,reply}.json` | Local Desktop list without the feature and its `result` frame with an empty `records` array. |
| `desktop-no-feature-get-{request,reply}.json` | Local Desktop get without the feature and its `elicitation_not_found` transport refusal. |
| `answer-refused-desktop-no-feature-{request,reply}.json` | Local Desktop Allow without the feature and its `elicitation_vault_recovery_passkey_required` transport refusal. |
| `README.md` | This index. |
| `SHA256SUMS` | SHA-256 for every other file, including this README and `card.filing.json`. |

Every successful handler reply, including answer-level conflicts, is recorded
with its outer `{"result":…}` frame. Transport refusals are recorded as their
exact `{"code","message"}` body without a `result` wrapper. Watch items are the
exact emitted JSON bytes.

The local Desktop makes the recovery file through the vault's
`recovery.passkey_seal_phone` call before sending Allow. That vault call is not
an Approvals request and is not part of this corpus. An Allow record alone makes
no file. Approvals cannot distinguish a sealed-but-late Allow from an unsent
one; the vault's seal record is the evidence. Decline calls only Cingulate.

This filing does not set `require_presence`, so the rule makes no
`operator.confirm` call on the local Desktop, paired Desktop or phone, and no
such sample exists. The development-phone and simulator refusals, and the
paired-device presence cases, remain pinned by the existing v1 and paired-vault
sample sets. V1 is unchanged.

Regenerate through the real handlers, or check every byte without writing:

```sh
cargo run -q -p cingulate-vectors --example generate_vault_recovery_passkey_served_vectors --locked
cargo run -q -p cingulate-vectors --example generate_vault_recovery_passkey_served_vectors --locked -- --check
```

The integration test also regenerates the corpus in memory and compares the
exact file set and bytes. `crates/cingulate-vectors/tests/pins.rs` separately
pins each corpus manifest, including the unchanged v1 manifest.
