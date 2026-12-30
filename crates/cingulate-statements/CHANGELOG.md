# Changelog

## Unreleased

- **0.5.0:** Read a single run of a program that gets a saved password on
  standard input. Two breaking changes: `LocalProgram` is still exhaustive
  and now has a `File` case, and `command` moved from `LocalUse` into `Sudo`
  and `Ssh`. Match the new case, show what the program receives, and use
  `ProgramRun::argument_lines` rather than joining the arguments. Until your app
  can show the new case, let the person only decline.

- **0.4.0:** Read `ck-vault-recovery-transfer-statement/v1` and build or read its
  signed allow envelope. **Show both computers' signed names and ids:** use
  `RecoveryTransfer::short_ids` beside the names. The envelope reader checks the
  statement binding and its time window, not the signature, route or clock.

- **0.3.0:** A `ck-secret-use-statement/v4` for a saved login may have `"sign_in": true`: the
  agent may then also press the website's sign-in button without asking again.
  `AgentSecret` has the new member `sign_in`. **Say it on your card,** and declare
  `secret-sign-in` when you do. Earlier versions refuse such a statement.
  A `v4` statement may also offer `hour` in `durations`: the hour starts with the person's
  yes. An app that shows it declares `secret-hour`.

- **0.2.0:** An API key's rule may name a port, and its host may be an IP address,
  in every version of the use and flow statements. `Rule` has the new member `port`
  (`None` means 443), and `Rule::text` gives the text for people. **Show the port:**
  use `Rule::text` where a page put `host` and `path_prefix` together itself.

- **0.1.0:** Closed readers for the vault's statements about secrets for a
  Fonso, uses on one computer, secrets, saved keys and connections for an
  automation, and vault access; `StatementSet` for a card with several
  statements; `Envelope` for the document that a device signs to approve them.
