# Vault access cards served by Cingulate, v1

For `ck-cingulate` 0.29.0. These files capture actual handler responses to
`vault_access` cards filed by `reserved:claustrum` using the five statements
from [Claustrum's pinned corpus](../vault-access-approval-vectors-v1/README.md).
The scratch store clock uses Claustrum's recorded `now_ms` (4000000000000).

| Files | Route and purpose |
|---|---|
| `*-filing-{request,reply}.json` | Claustrum's filing and the card id Cingulate assigns. |
| `enroll-*-get-{request,reply}.json` | Verified Alfonso desktop. Enrollment with zero or four initial grants. |
| `grant-*-get-{request,reply}.json` | Production phone. One grant, with or without a member id, and with unusual valid characters. |
| `{desktop,phone}-list-{request,reply}.json` | Both apps list the same five pending cards. |
| `enroll-four-grants-watch-created.json` | Desktop `consent.watch_pending` changed item. |
| `answer-phone-allow-{request,reply}.json` | The phone records Allow after a separate approval to the vault (not shown here). |
| `answer-desktop-allow-{request,reply}.json` | The desktop records Allow after a separate approval to the vault (not shown here). |
| `answer-desktop-decline-{request,reply}.json` | The desktop records Decline; no vault envelope is sent. |
| `answer-refused-*-{request,reply}.json` | Refused callers: plain local, simulator, development-only local operator, development phone, unverified phone and another verified app. |

Requests are complete management call bodies. Successful replies are the
handler's exact JSON response bytes. Refusal files show the handler's
transport error code and message without the frame header. See
[the app contract](../../docs/contracts/consent-phone-v2.md#vault-access-approvals-0290)
for the statement layouts and separate vault approval step.

The integration test regenerates every file and checks the exact file set and
bytes, including `SHA256SUMS`. To write a new set after changing the handler:

```sh
CK_EMIT_VAULT_ACCESS_VECTORS=1 cargo test --locked -p cingulate-vectors --test vault_access vault_access_served_cards_regenerate_byte_for_byte -- --exact
```
