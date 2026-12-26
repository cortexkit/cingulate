# Went-back permissions, v1 (0.88.0)

The real Approvals handler runs against a fake daemon catalog and two holders
(`cerebellum`, Browser and Computer Use, and `plexus`, Service Connections) on a
scratch SQLite store and a manual clock. The mark file sits in a scratch folder
outside the data folder. All names, devices and IDs are invented. See
[permissions/v1](../../docs/contracts/permissions-v1.md#went-back-permissions-0880).

A restore here puts back a `VACUUM INTO` snapshot of `store.db` taken on Sunday
(`1797796800000` ms), while the mark file outside the data folder stays at its
newer count (mark 6 against the database's mark 1). At the next start Approvals
notices the gap and stores the open notice `{to_ms, noticed_at_ms}` beside its
next mark.

List and `seen` requests are recorded with the route's stamp fields, method,
request body and reply (or `error` for refusals). Every `went_back_seen` call here
runs through `Handler::handle_stamped`, which has no confirmation route: it
answers `{}` without any confirmation or "Verify it's you" prompt.

| File | What it shows |
| --- | --- |
| `list-phone.json` | On a paired phone with `"clientFeatures": ["permissions-went-back"]`, `permissions.list_all` carries `went_back: {to_ms, noticed_at_ms}` beside `modules`. `to_ms` is the Sunday snapshot's mark time; `noticed_at_ms` names this notice. |
| `list-local-desktop.json` | The same list with the notice on the local desktop route (`direct` with the verified `alfonso-desktop` peer app). |
| `list-without-feature.json` | The same listing on the phone with and without `permissions-went-back`: without it `went_back` is omitted and `version` is the SHA-256 of `modules` as before. |
| `unchanged.json` | A request with the feature and `since_version` equal to the notice list's `version` answers `{"version":…,"unchanged":true}` without `modules` or `went_back`, because `version` covers `went_back`. |
| `seen.json` | `permissions.went_back_seen {"noticed_at_ms":…}` naming the open notice answers `{}`. No confirmation is asked. |
| `list-after-seen.json` | After `seen`, the list with the feature no longer has `went_back`, and its `version` equals the version a reader without the feature gets. A reader polling with the notice's `version` as `since_version` therefore gets the full list again. |
| `seen-again.json` | An older `noticed_at_ms` on an open notice answers `{}` and leaves it open (`still_open_after_older`); calling `seen` again after the notice was already ended also answers `{}` and changes nothing. |
| `two-restores.json` | Two restores before anybody looked. After the first (`first_notice`) the line names Sunday. After putting back a later snapshot taken while that notice was still open, `after_second_restore` still names Sunday (`to_ms` kept from the earlier open notice) with the new `noticed_at_ms`. |
| `refused-body.json` | Five bodies that aren't exactly `{"noticed_at_ms": <nonnegative integer>}` are refused with `elicitation_invalid_request`, and `notice_still_open` shows the notice stayed open. |
| `SHA256SUMS` | Checksums for this README and every JSON case. |

Regenerate from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_went_back_vectors --locked
```

Append `-- --check` to compare with the committed files without writing. CI and
`scripts/check-vectors.sh` run that check.
