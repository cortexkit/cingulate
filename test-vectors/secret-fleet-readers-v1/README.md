# Fleet secret reader samples, v1

Recorded from the provider's real handlers, provider tag
`secret-fleet-readers-v1`. The five JSON files are the tag's bytes, unchanged;
Cingulate did not write or edit them. Every id, key and signature in them is
invented test data, and no sample carries a secret value.

The vault is computer `0000000000000000000000000000000a` in fleet
`0000000000000000000000000000000f`, and the paired phone
`00000000000000000000000000000009` signs every answer.

| File | What Cingulate checks |
|---|---|
| `switch-cards.json` | The vault files each recorded `consent.request` on its own route, and the phone's `consent.get` renders every filed record with `default: decline`. |
| `card-answers.json` | Each recorded phone answer replays through `consent.answer`; an accepted answer's feed record and requester read carry the recorded members. |
| `approve-envelopes.json` | Approvals' fleet envelope checks accept every envelope the vault grants and refuse every envelope the vault refuses for a reason visible on the card. |
| `flow-requests.json` | Records no call on Approvals' routes. |
| `removals.json` | Records no call on Approvals' routes; its `fleet-not-home` listing and revoke also feed `permissions-secret-fleet-served-v1`. |

The replay is `crates/cingulate-vectors/tests/secret_fleet_readers.rs`:

```sh
cargo test -p cingulate-vectors --locked --test secret_fleet_readers -- --nocapture
```

`SHA256SUMS` lists every file in this folder except itself, and
`crates/cingulate-vectors/tests/pins.rs` pins it.
