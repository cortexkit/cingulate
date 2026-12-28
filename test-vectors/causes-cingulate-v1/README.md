# Why Approvals refused a call

`causes-cingulate.json` is the published list of causes, byte for byte as printed by `ck-cingulate --causes`. It also
has the `phrases` of the cards that Approvals writes itself; [`card-words-v1`](../card-words-v1/README.md) shows such cards.
Each other JSON file shows actual replies from Approvals. `health.json` has its answers to `health.check`.
`module-list-unread.json` and `module-removals.json` show what Approvals passes on when another module says why; they
are described at the end, like `one-of-several-not-saved.json`. All others are error replies, and the filename names the cause in `detail.causes`.
The outer `code` still tells an app what kind of error it received. The cause tells it what to say in the person's
language. The English `message` remains useful for troubleshooting.

When Approvals can't use its database, there are two causes. The first, `approvals_unavailable`, says what that means
for the person. The second says why. It belongs to the library `cortexkit-store` (`"module": "cortexkit-store"`), whose
own list all parts of CortexKit share; its value `module` names the part whose database it is.

The samples cover opening a damaged, foreign, busy, newer or unavailable database; filing a card when the disk has
no space; a module list that does not answer; a missing app feature; a single permission that is too large to
confirm; a batch that is too large to confirm at once; and an attempt to delete the history without verifying that
it's you. Five causes of the list have no sample, because no error reply has them. `settings_unreadable` comes with the
health report. `database_open_to_others`, `never_started`, `permissions_expired` and `removals_waiting` come with the
findings of `ck doctor`.

`module-list-unread.json` is `permissions.list_all` with a module that refuses its list. `module-removals.json` has
one case for each answer of `permissions.revoke` that can carry a module's reasons. `module_answers` is what the
module sent to Approvals, and `reply` is what the app gets. The module and its codes are invented, except in the two
`catching_up` cases: they have the refusal of Browser and Computer Use 0.3.0. Its code is spelled like an error of
Approvals, but beside `refused` it doesn't say that nothing was removed.

`one-of-several-not-saved.json` is a removal of three permissions when the disk is full for the second one.

Regenerate with `cargo run --locked -p cingulate-vectors --example generate_causes_vectors`. Add `-- --check` to compare
without changing any files. `SHA256SUMS` records the bytes in this folder.
