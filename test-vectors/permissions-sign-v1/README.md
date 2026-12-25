# "Confirm" and "Allow again" on the Permissions page (0.78.0)

Recorded from the real handler, for a paired phone. The rules are in
[permissions-v1](../../docs/contracts/permissions-v1.md#signing-on-the-permissions-page-0780)
and, for the last step, in
[consent-requester-v2](../../docs/contracts/consent-requester-v2.md#fleetrecord_publish-0780).

- `list.json`: the page with a permission that waits for "Verify it's you", a denial
  on all computers and one on two computers. `with_the_feature` and
  `without_the_feature` are the two forms, for an app that declares `permissions-sign`
  and for one that doesn't, each with its own `version`.
  `connected_devices_does_not_answer` shows how a page says that it couldn't ask.
  Of two permissions with `stopped_by`, one names a row that isn't there and is
  served with a `problem` in place of `stopped_by`. That one also has a `removal_note`, the sentence for the
  question before a removal. The other points to the shared denial, whose `line`
  gives its whole sentence to apps with the feature (0.79.0).
- `confirm.json`: one permission, two rows of one record, and two records under one
  signature. The confirmation of `a_permission_that_replaced_another` replaces both.
  `confirmed_on_a_second_device` shows the same record confirmed again,
  three seconds later: the first container stays. Each record's `confirms` (0.81.0)
  holds the permission that it confirms, for the app to compare.
- `lift.json`: two denials of the same computers in one lift, which is dated like the
  later one of them, and denials of other computers in a lift of their own.
- `refusals.json`: every refusal except the one for permissions that are too long for
  one call (`elicitation_request_too_large`), whose request would be larger than all
  the other files.

In each `prepare`, `module_records` holds the answers of `permissions.record`. In each
`publish`, `signed` holds the text that the device signed. The keys are made up for
these samples.

All names, addresses and ids are invented. To regenerate the files and
`SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_permissions_sign_vectors --locked
```

Append `-- --check` to compare without writing.
