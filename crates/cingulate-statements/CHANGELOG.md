# Changelog

## Unreleased

- **0.2.0:** An API key's rule may name a port, and its host may be an IP address,
  in every version of the use and flow statements. `Rule` has the new member `port`
  (`None` means 443), and `Rule::text` gives the text for people. **Show the port:**
  use `Rule::text` where a page put `host` and `path_prefix` together itself.

- **0.1.0:** Closed readers for the vault's statements about secrets for a
  Fonso, uses on one computer, secrets, saved keys and connections for an
  automation, and vault access; `StatementSet` for a card with several
  statements; `Envelope` for the document that a device signs to approve them.
