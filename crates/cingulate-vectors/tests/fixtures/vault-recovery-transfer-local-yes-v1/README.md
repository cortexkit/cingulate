# A recovery key that a person gives right at the computer

Recorded by the vault from its own handlers; `cases.json` is unchanged. After "Verify it's
you", the vault signs the yes with a key that lives only in its own process, and Alfonso
passes the envelope and the signature on. So the fingerprint in the envelope belongs to no
approval key that this computer knows, and only the vault can check it.

`tests/secrets/recovery_transfer_local_yes.rs` asks the two questions about the apps, files
the card and answers it with these bytes. Names, ids and keys are invented.
