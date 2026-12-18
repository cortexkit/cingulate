# Paired desktop vault cards v1

These samples show what Cingulate serves to Alfonso Desktop on another
computer through Connected Devices. The daemon stamps the Connected Devices
principal `reserved:callosum`, the `fed-app:11111111111111111111111111111111`
harness and the federated peer class `app`. The `fed-sim:` samples use the
class `sim`. Neither route identity comes from the request body. The
production-build stamp attests a phone connection; the paired desktop does
not use it and instead needs the daemon check to record these approvals.

Each card requires presence and defaults to Decline. The desktop declares
the corresponding `clientFeatures` token to list and fetch the card and to
record an approval:

| File prefix | Card kind | Feature | Approval payload |
| --- | --- | --- | --- |
| `secret-use` | `secret_use` | `secret-use-approval` | `envelope_b64url` |
| `vault-access` | `vault_access` | `vault-access-approval` | Choice only |
| `manifest-binding` | `manifest_binding` (bot binding) | `manifest-binding-approval` | `envelope_b64url` |
| `broker-action` | `broker_action` | `broker-action-approval` | `envelope_b64url` |
| `config-plan` | `config_plan` (settings plan) | `config-plan` | `statement` and `signature_b64url` |
| `flow-install-secrets` | `flow_install` with secrets | `secret-use-approval` | `envelope_b64url` |
| `vault-recovery-passkey` | `vault_recovery_passkey` | `vault-recovery-passkey` | Choice only |

Each `*-request.json` is the request envelope, `*-reply.json` is the result
envelope and `*-refusal.json` is the transport error body. Every card has
the following files (after its prefix):

| File suffix | Contents |
| --- | --- |
| `list-pending-{request,reply}.json` | `consent.list_pending` on the paired desktop with the feature; lists the card. |
| `list-hidden-{request,reply}.json` | The same call and route without the feature; lists no cards. |
| `get-{request,reply}.json` | `consent.get` on the paired desktop with the feature; returns the card. |
| `answer-sim-{request,refusal}.json` | The approval sent from the simulator; refused with `elicitation_operator_required`, without a prompt. |
| `answer-presence-declined-{request,reply}.json` | The paired desktop sends the approval, but the person declines the daemon check; `elicitation_presence_required` returns the still-pending card. |
| `answer-confirmed-{request,reply}.json` | The paired desktop retries with identical bytes; the daemon confirms and Cingulate records `presence: "verified"` and the stamped `answeredDevice`. |
| `operator-confirm.json` | The daemon request body used for both desktop attempts; the summary is the card title and the route is the one answering. |

The paired desktop does not send `userPresence`. These samples cover only
what Cingulate serves and records, not vault authorization, recovery-file
creation, or signature verification. Vault access and recovery passkey
statements are served in the card, not sent back in the answer. The data
is invented; the test uses fake daemon route and presence facts and a
scratch store. See the [app contract](../../docs/contracts/consent-phone-v2.md).

`config-plan-answer-sim-request.json`, `config-plan-answer-presence-declined-request.json`,
`config-plan-answer-confirmed-request.json` and `config-plan-answer-confirmed-reply.json`
contain an opaque statement from before `config-plan-local/v1` and are checked
by checksum only. The presence test still exercises a paired v3 answer and
compares the unaffected frames. See [config-plan-local-v1](../config-plan-local-v1/README.md)
for current statement behavior.

Check every byte (including `SHA256SUMS`, which covers every other file):

```sh
cargo test -p cingulate-vectors --locked --test desktop_paired_vault_cards
```

To regenerate, prefix that command with `CK_EMIT_DESKTOP_PAIRED_VAULT_CARDS_VECTORS=1`,
then update this corpus's manifest pin in `crates/cingulate-vectors/tests/pins.rs`.
