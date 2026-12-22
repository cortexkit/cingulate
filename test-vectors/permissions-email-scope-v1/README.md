# Permissions email rule scope (`permissions-email-scope-v1`)

The provider replies are stand-ins for Plexus (Service Connections/Gmail) and
Cerebellum (Browser and Computer Use/Apple Mail), not samples from those
modules. The replies to the operator are captured from Cingulate's real
`permissions.list_all` and `permissions.revoke` handlers on a Callosum phone
route. The revoke uses the same route confirmation as other permission revokes.

| Case | What it shows |
|---|---|
| `served-list-new-reader` | The `email-scope` feature shows Gmail exact rules on two connections, a Gmail domain rule, and two Apple Mail anyone rules on separate accounts. |
| `served-list-old-reader` | The same five rows without `email_scope`. |
| `served-revoke-one-mail-account` | The existing module/id revoke for the personal Apple Mail row. |
| `served-list-after-revoke` | The work account's Apple Mail row and all Gmail rows remain. |
| `served-list-malformed` | The row ids identify the malformed inputs; both providers still return `ok`, and every row is kept without its malformed `email_scope`. |
| `served-list-replies-reader` | A reader declaring `email-scope` and `email-scope-replies` receives one Gmail and one Apple Mail reply-only rule. Each `from` names the address to which people write, not the account's own address. |
| `served-list-replies-email-scope-reader` | A reader with only `email-scope` gets the same two rows without `email_scope`. |
| `served-list-replies-old-reader` | A reader with neither feature gets the same projection as the email-scope-only reader. |
| `served-list-replies-malformed` | Reply scopes with two `from` addresses, no `from` address or a `value` are dropped. A denial carrying a reply scope keeps the row and `effect: "deny"` but also loses the scope. |

Reply-only rules and their second reader feature were added in 0.67.0. Their
cases are additive: the original five cases retain their bytes.

Since the `permissions-email-scope-v1` tag, Gmail scopes include a required
`connection_id`. The samples also show separate grants on two connections and
malformed connection ids, including a forbidden Apple Mail connection id.

List cases include the stand-in `provider_replies`, keyed by holder module.
See [permissions/v1](../../docs/contracts/permissions-v1.md) for the wire
rules. Regenerate from the workspace root with
`cargo run -p cingulate-vectors --example generate_vectors --locked`; add
`-- --check` to compare the JSON, canonical JSON, hashes and `SHA256SUMS`
without writing.
