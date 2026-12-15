# Credential Vault fleet revoke reader fixture

`README.md`, `cases.json`, and `SHA256SUMS` are copied byte for byte from
Claustrum's `fleet-revoke-v1` tag (commit `d5ac28eadec6fe7be781bb79f466b161543b2070`),
under `crates/credentials-module/tests/fixtures/fleet-revoke-v1/`.

Cingulate's reader test replays the Vault's `permissions.list` and
`permissions.revoke` response bodies. The first scoped `this_computer` revoke
forwards after confirmation. The Vault then omits the removed row from its
inventory. A scoped retry with the old `grant_id` is refused as `row_changed`
before confirmation or forwarding. The legacy `{module, id}` path does forward
after confirmation, and maps the Vault's recorded `not_found` to `already_gone`.

At this tag the Vault does not advertise `grant-revoke/v1`, so Cingulate emits
no durable grant-revoke event. The separate `fleet-revoke/v1` intent in the
fixture is queued by the Vault itself.
