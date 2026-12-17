# Changelog

## Unreleased

- **0.3.0:** Bind an automation's computer, install, version, and code in its
  holder and row key. Render agent secrets with signed destinations and carry
  HTTP methods on automation rows for method-bound keys. Sudo targets follow
  the vault's limits, a local program's computer is named in
  `destination_computer`, and every short ID on a card comes from one set, so a
  machine shows the same short ID in the computer list and in row names. These
  additions use `grant-payload/v2`.

- **0.2.0:** Encode and decode [grant-payload/v2](../../docs/contracts/grant-payload-v2.md)
  action groups alongside version 1. `RowInput` takes a `groups` list. The fact
  projection exposes `(id, digest)` group references separately from action IDs;
  a guard must validate and expand them from its own vocabulary before enforcing
  a grant. A group-only row has no explicit action IDs.
