# Related permissions, v1 (0.94.0)

These are real replies from Approvals using invented permissions. See the
[permissions contract](../../docs/contracts/permissions-v1.md#related-permissions-0940).

- `list-live.json` shows a bot's permission and three repository permissions
  that end with it. The bot rows name a service. A separate permission names
  a plugin instead. `list-last-read.json` shows the same rows when the modules
  can't be reached.
- `link-*.json` show when Approvals removes a link: the named row is missing,
  filtered out, listed twice, held by someone else, a “Don't allow”, the same
  row, or part of a chain; the dependent row is a “Don't allow”; or the link
  isn't a string. The rows themselves are kept.
- `revoke-ended.json` shows the reply when the bot and its three repository
  permissions ended. `revoke-without-ended.json` makes no claim about what else
  ended. Read the list again rather than guessing.
- `history.json` shows a single history entry for each example removal. In the
  grouped entry the pressed permission comes first; the others follow in the
  order the reply reported them.

Use `ends_with_row` only within the list from the same module on the same
computer. If a link is missing, don't guess from names or scopes. A dependent
permission can still be removed on its own. None of these fields changes what
can be removed or who can remove it.

Regenerate or check the samples:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_linked_rows_vectors --locked
cargo run -q -p cingulate-vectors --example generate_permissions_linked_rows_vectors --locked -- --check
```
