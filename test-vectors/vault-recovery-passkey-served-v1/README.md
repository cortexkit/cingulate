# Vault recovery passkey cards served by Cingulate, v1

For `ck-cingulate` 0.36.0. These files record the `vault_recovery_passkey`
card through Cingulate's handlers. All identities and recovery material are
for tests only. Each independent scenario starts with an empty scratch store
and a clock set to `issued_at_ms` from the statement in `card.filing.json`
(`1800000000000` ms). Unless noted below, the phone requests use a route that
the daemon would identify as a paired production phone.

| Files | Route and purpose |
|---|---|
| `card.filing.json` | Unchanged `consent.request` params copied from the vault's `recovery-passkey-phone-vectors-v1` sample set. This checked-in copy is the test input. See the [requester contract][requester]. |
| `recovery-passkey-filing-{request,reply}.json` | Complete filing call and the exact reply from Cingulate, including its assigned card ID. See the [requester contract][requester]. |
| `phone-{list,get}-{request,reply}.json` | The paired phone declares `clientFeatures: ["vault-recovery-passkey"]` and reads the pending card. See the [phone contract][phone]. |
| `recovery-passkey-watch-created.json` | The phone's first `changed` item, containing the pending card. See the [watch contract][watch]. |
| `answer-phone-{decline,allow}-{request,reply}.json` | The phone records Decline or Allow on separate filings. In production the phone makes the recovery file outside Cingulate before recording Allow. See the [phone contract][phone]. |
| `expired-phone-{list,get}-{request,reply}.json`, `recovery-passkey-watch-expired.json` | At the deadline the pending list no longer shows the card, but get and watch still show its `expired` state without a choice. See the [phone][phone], [get][get] and [watch][watch] sections. |
| `answer-after-expired-allow-{request,reply}.json` | Allow at the deadline refuses with `elicitation_expired`. See the [phone contract][phone]. |
| `requester-withdraw-{request,reply}.json` | The vault withdraws a still-pending card. See [requester withdrawal][withdraw]. |
| `withdrawn-phone-{list,get}-{request,reply}.json`, `recovery-passkey-watch-withdrawn.json` | The withdrawn card leaves the pending list; get and watch show its `withdrawn` state without a choice. See the [get][get] and [watch][watch] sections. |
| `answer-after-withdrawn-{allow,decline}-{request,reply}.json` | After withdrawal, neither choice takes effect. Both return `ok: false` and `code: "conflict"` in a normal reply containing the withdrawn card, not a transport refusal. See the [answer contract][answer]. |
| `{phone-no-feature,development-phone,desktop}-{list,get}-{request,reply}.json`, `answer-refused-{phone-no-feature,development-phone,desktop}-{request,reply}.json` | A production phone without the feature, a development phone, and the verified desktop app cannot see or answer the card. List omits it, get refuses `elicitation_not_found`, and answer refuses `elicitation_vault_recovery_passkey_required`. See the [phone contract][phone]. |
| `simulator-{list,get}-{request,reply}.json`, `answer-refused-simulator-{request,reply}.json` | The simulator is not a consent operator. List and answer refuse `elicitation_operator_required`; the phone-shaped get refuses `elicitation_requester_refused`. See the [watch][watch], [get][get] and [answer][answer] sections. |
| `README.md`, `SHA256SUMS` | This index and the SHA-256 digest of every file except `SHA256SUMS` itself. |

The vault recorded its sample exchange against a Cingulate stand-in. Its
`card.filed.json` shows the unwrapped reply body and substitutes a fixed string
for the stand-in's elicitation ID. The test checks
that the actual reply body contains exactly one string member, `elicitation_id`,
not that the IDs match. The recorded reply keeps the live ID and the outer
`result` envelope. All successful replies and watch items keep the handler's
exact bytes; transport refusals record the code and message without the frame
header.

The tagged filing does not set `require_presence`. The phone projection in
`phone-get-reply.json` omits `requirePresence` (it does not send `false`). The
recorded answer requests therefore omit `userPresence`.

The integration test regenerates the captures and checks the exact file set and
bytes, including `SHA256SUMS`. To write a new set after changing the handler:

```sh
CK_EMIT_VAULT_RECOVERY_PASSKEY_VECTORS=1 cargo test --locked -p cingulate-vectors --test vault_recovery_passkey vault_recovery_passkey_served_cards_regenerate_byte_for_byte -- --exact
```

[requester]: ../../docs/contracts/consent-requester-v2.md#vault-recovery-passkey-requester-0360
[phone]: ../../docs/contracts/consent-phone-v2.md#vault-recovery-passkey-approvals-0360
[watch]: ../../docs/contracts/consent-phone-v2.md#consentwatch_pending
[get]: ../../docs/contracts/consent-phone-v1.md#consentget
[answer]: ../../docs/contracts/consent-phone-v1.md#consentanswer
[withdraw]: ../../docs/contracts/consent-requester-v1.md#updating-or-withdrawing-an-open-card
