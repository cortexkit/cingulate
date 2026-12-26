# Why Approvals refused a call

`causes-cingulate.json` is the published list of causes, byte for byte as printed by `ck-cingulate --causes`.
Each other JSON file shows an actual error reply from Approvals. The filename names the cause in `detail.causes`.
The outer `code` still tells an app what kind of error it received. The cause tells it what to say in the person's
language. The English `message` remains useful for troubleshooting.

The samples cover opening a damaged, foreign, busy, newer or unavailable database; filing a card when the disk has
no space; a module list that does not answer; a missing app feature; a single permission that is too large to
confirm; a batch that is too large to confirm at once; and an attempt to delete the history without verifying that
it's you. `settings_unreadable` is published for a future health report and is not sent in an error reply.

Regenerate with `cargo run --locked -p cingulate-vectors --example generate_causes_vectors`. Add `-- --check` to compare
without changing any files. `SHA256SUMS` records the bytes in this folder.
