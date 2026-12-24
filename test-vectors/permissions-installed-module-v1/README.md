# Installed module holders on the Permissions page, v1 (0.77.0)

An `installed_module` holder is a module that the person installed, which the
CortexKit service starts itself, and which isn't one of CortexKit's own modules.
`kind: "module"` stays for CortexKit's own modules. These samples come from the
real Approvals (Cingulate) handler against a fake daemon and a fake provider
(`prefrontal`, display name `Agent Coordination`) that declares `permissions/v1`.
All ids, paths and labels are invented.

See [permissions/v1](../../docs/contracts/permissions-v1.md#installed-module-grants-0770).

## Rows (`provider-list.json`)

The provider's `permissions.list` holds two rows for `key-guard`, and both carry
`scope: "chat_module"`. Neither names an `agent_id` (top-level or in `holder`), so
an `agent_id`-filtered `permissions.list` returns no rows (`agent-alf` is an
invented agent id used only for the filtered request):

| Row `id` | Holder | `effect` | `scope_label` | Shown by a reader as |
| --- | --- | --- | --- | --- |
| `chat-key-guard-allow` | `{"kind":"installed_module","module_id":"key-guard"}` (no `label`) | absent (allow) | `Can change your messages and stop tool calls` | `key-guard, a module you installed` (id shown once) |
| `chat-key-guard-deny` | `{"kind":"installed_module","module_id":"key-guard","label":"Key Guard"}` | `deny` | `Key Guard may not work in your chats` | `Key Guard (key-guard), a module you installed` |

`label` is only the module's own claim about its name. A surface never labels an
`installed_module` row a CortexKit module, and Approvals does not fill `holder.label`
from the daemon catalog for this kind (it fills only `kind: "module"` holders).

## Files

| File | What it records |
| --- | --- |
| `provider-list.json` | Provider `permissions.list` calls with `{}` and `{"agent_id":"agent-alf"}`, and their replies. |
| `list-all.json` | Unfiltered `permissions.list_all {}` on a production paired phone route, with the page reply exactly as served (`status: "ok"`, both rows unchanged, and `version` hashing the `modules` array serialized using the JSON Canonicalization Scheme (RFC 8785)). |
| `list-all-agent-filtered.json` | `permissions.list_all {"agent_id":"agent-alf"}` on the same route: such rows appear only in an unfiltered list, so `grants` is `[]`. |
| `revoke-allow.json` | Removing the allowing row with `permissions.revoke {"module":"prefrontal","id":"chat-key-guard-allow"}` on the phone route. Uses the ordinary `permissions.revoke` confirmation (`Revoke this permission in Agent Coordination`), records `daemon_answer`, `provider_calls` and `reply` (`{"outcome":"revoked"}`), and shows `list_after` (only the denial row remains). |
| `revoke-deny.json` | Removing the `deny` row (`...id":"chat-key-guard-deny"`) on the phone route. Removing a denial can widen access, so it uses the `"Verify it's you"` device check `permissions.unblock` with summary `Remove the "Don't allow" rule "Key Guard may not work in your chats" for Key Guard (key-guard) in Agent Coordination` — naming `module_id` beside `label`. Records `reply` (`{"outcome":"revoked"}`) and `list_after` (only the allowing row remains). |
| `SHA256SUMS` | Checksums for this README and every JSON file. |

`operator_confirm` is the exact control body sent to the daemon; `daemon_answer`
is the scripted answer the daemon harness gave it. Each removal runs on a fresh
store starting from both provider rows.

Regenerate and check the complete corpus:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_installed_module_vectors --locked
cargo run -q -p cingulate-vectors --example generate_permissions_installed_module_vectors --locked -- --check
cargo test --locked -p cingulate-vectors --test permissions_installed_module
```
