# One signature for several shared settings

Requests and replies of `fleet.setting_publish` when a device signed several settings at
once. See
[`docs/contracts/fleet-setting-publish-v1.md`](../../docs/contracts/fleet-setting-publish-v1.md#one-signature-for-several-settings-0860).
An app signs like this only where `catalog.list` advertises `fleet-setting-list/v1`.

`signing` shows for each of two devices what it signed: the digests in ascending order with
the setting (`of`) that each belongs to, the exact text (`text_b64url`), its public key and
the signature. `phone` has a P-256 key, `windows_desktop` an RSA key. Both keys are made up
and stand only in the tests.

`cases` holds one call for each setting, with the same `signer`, `digests` and
`signature_b64url` every time. Each ran against a hub of its own that was empty before.
`write` is what the hub holds afterwards.

| Case | What happens |
| --- | --- |
| `phone/browser-check`, `phone/notes-limit` | Published. The container carries the whole list, so each computer checks it without the other settings |
| `phone/mail-check` | `stale`: the setting should replace another value, but the hub has none. The two others are published all the same |
| `windows_desktop/…` | The same three with the RSA key |
| `own_digest_missing` | The list doesn't hold this record's digest |
| `not_ascending`, `one_digest`, `repeated_digest` | The list isn't in the only accepted form |

Write the files again with
`cargo run -p cingulate-vectors --example generate_fleet_setting_list_vectors --locked`;
`-- --check` compares only.
