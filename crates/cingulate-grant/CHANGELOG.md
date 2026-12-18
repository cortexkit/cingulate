# Changelog

## Unreleased

- **0.4.0:** Render `keep_existing` as “Keep these permissions?” unless every
  row names a bot subject. Bot-only cards keep “Keep what your bots can do
  today?”. Signed payload bytes and validation are unchanged.

- **0.3.0:** Bind an automation's computer, install, version, and code in its
  holder and row key. Agent-held secrets require signed `workers` coverage in
  the holder, exposed in cards and grant facts. Head-and-workers grants do not
  expire, use distinct row keys, and cannot overlap head-only rows in the same
  payload. Render secret destinations and carry HTTP methods on automation rows
  for method-bound keys. Sudo targets follow
  the vault's limits, a local program's computer is named in
  `destination_computer`, and every short ID on a card comes from one set, so a
  machine shows the same short ID in the computer list and in row names. These
  additions use `grant-payload/v2`.

- **0.2.0:** Encode and decode [grant-payload/v2](../../docs/contracts/grant-payload-v2.md)
  action groups alongside version 1. `RowInput` takes a `groups` list. The fact
  projection exposes `(id, digest)` group references separately from action IDs;
  a guard must validate and expand them from its own vocabulary before enforcing
  a grant. A group-only row has no explicit action IDs.
