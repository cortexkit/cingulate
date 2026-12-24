# cingulate-grant

Canonical grant payloads and deterministic card rendering. The crate decodes
[`grant-payload/v1`](../../docs/contracts/grant-payload-v1.md) and
[`grant-payload/v2`](../../docs/contracts/grant-payload-v2.md) against the facts
of a carrying fleet grant record. It does not verify signatures or enforce
permissions.

Version 0.4.0 changes three things:

- A `keep_existing` card is titled “Keep what your bots can do today?” only
  when every row has `subject.kind: "bot"`; otherwise it is “Keep these
  permissions?”. This changes the rendered card, not the signed payload.
- A `credential` subject held by an automation (`flow` holder) requires a signed
  `destination`, limited to the `agent_api_key` kind and checked exactly like a
  secret's. The card shows it as `subject.destination` and
  `subject.destination_line` (“Sent only to …”), next to the credential's
  served name. Credentials held by anything else are unchanged.
- `short_id` is public: the display-only short machine ID used on cards.

Version 0.4.1 also accepts GitHub Enterprise Managed User owners in repository
keys: the owner may end with `_` and a 3–8 character lowercase alphanumeric
company code, with the whole owner still at most 39 characters.

Version 0.5.0 accepts a `port` and IP addresses in the rules of an API key, and
makes `rule_text` public: the text that a card shows for one rule, such as
`nas.home.example:8443/api` or `[2001:db8::1]/v1`.

See the [changelog](CHANGELOG.md) for other version changes.
