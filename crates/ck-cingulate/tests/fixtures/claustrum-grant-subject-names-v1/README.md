# Credential Vault cards with display names

The JSON files and `SHA256SUMS` are copied byte for byte from Claustrum's
`grant-subject-names-v1` tag (commit `860c5fe3aece9192a618c10e0cb7fa0e8b5cb9e0`),
under `crates/credentials-module/tests/fixtures/grant-subject-names-v1/`. Each
JSON file is the complete `consent.request` body that the vault files.

The `cingulate-vectors` `grant_card` tests file each one as the vault, check
that a paired phone sees every name, approve with a test key and read the answer
back. `test-vectors/bot-grants-served-v1/named-cards.json` holds the cards as
apps receive them.
