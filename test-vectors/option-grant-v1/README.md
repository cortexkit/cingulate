# Signed permissions on ordinary cards (0.78.0)

Cards of kind `consent` that carry permissions to sign, behind an option and
behind the ticks of a section, recorded from the real consent handler. The
[filing](../../docs/contracts/consent-requester-v2.md#signed-permissions-on-an-ordinary-card-0780)
and [reading](../../docs/contracts/consent-phone-v2.md#signed-permissions-on-an-ordinary-card-0780)
rules are in the contracts.

`phone.json`, `paired-desktop.json` and `local-desktop.json` hold the same cases,
one per route:

- `option`: "Always allow emails to anna@example.com". List and get for an app
  with and without `option-grant`, three refused answers, the signed answer, the
  same answer again, another signature, and the filer's three reads.
- `option_as_local_choice`: the same card, answered by an app without the feature.
  The filer reads no `grant_containers`: the choice counts on this computer only.
- `option_declined`, `option_with_two_rows` and `option_that_replaces`, which
  replaces an older permission.
- `option_with_check`: the option requires "Verify it's you". Its signature stands
  for the check, so nobody is asked. `key_book` is what Connected Devices
  knows. Without it the answer can't be checked, and a wrong signature is refused.
- `section`: which of three Fonsos may use Gmail, with two ticked, and the reply of
  `consent.picked_grants`. `section_nobody` is the same card with no ticks.
- `nine_sections`: one signature over the list of nine permissions.
- `section_refusals`: a tick that changed after signing, and refused questions.
- `filed_again`: the same filed twice under one `dedup_key`, with new ids, times and
  a new name. The card keeps its first record.

`signed` says which text the device signed, and with which key. The key is made up
for these samples. In these three files Approvals doesn't know the person's setting,
so `signing` is always `"check"`.

- `tap.json` (0.80.0): a phone whose second key signs after a tap, without "Verify
  it's you". `setting` is the person's setting, and `key_book` what Connected Devices
  knows, with the second key in `tap_devices`. `signed_with_tap` was made with the
  second key, `signed_with_check` with the first.
  - `option`: a tap is enough for the permission behind an option. The answer has no
    `presence`.
  - `option_after_stricter_setting`: the setting changes while the card is open. The
    tap is refused, the list says `"check"` and has another `revision`, and the first
    key is accepted.
  - `option_on_card_with_check`: the card asks for "Verify it's you" itself.
  - `sections_with_one_everyday` and `sections_with_two_everyday`: two permissions
    behind ticks. One of them, or both, say `"tap"`, but a tap never signs two.
  - `signature_over_something_else`: a wrong signature with the second key.
- `filing-refusals.json`: one filing for each case that is refused.
- `record-publish.json`: `fleet.record_publish` from an app and from Agents and
  Projects, repeated, signed again on another device, with another permission under
  the same id, and from a module that may not call it.

All names, addresses and ids are invented. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_option_grant_vectors --locked
```

Append `-- --check` to compare without writing.
