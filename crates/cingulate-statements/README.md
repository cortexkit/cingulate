# cingulate-statements

Read what the Credential Vault asks for, and build the envelope that approves it.

When a person approves a card of the vault, their device signs an *envelope*: a
small canonical JSON document that names the SHA-256 of each *statement* it
allows. The vault writes the statement, and it says what is asked. The person
must see exactly what the statement says, and the envelope must name exactly the
bytes that were shown. This crate does both halves. Approvals uses the same
crate when a card is filed, so an app and the service read a statement alike.

```rust
use cingulate_statements::{Body, Destination, Device, Duration, Envelope, StatementSet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `secretUse.items` of the card: a request id and the statement's base64url.
    let items = [(
        "01HF7YAT000000000000000001",
        "eyJhZ2VudF9pZCI6ImFnZW50LUEiLCJjb3ZlcmFnZSI6InNjb3BlIiwiZHVyYXRpb25zIjpbIm9uY2UiLCJob3VyIiwic2Vzc2lvbiIsInBlcm1hbmVudCJdLCJtZW1iZXJfaWQiOiJmZWQtY29tcHV0ZXI6MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIiLCJyZXF1ZXN0X2V4cGlyZXNfYXRfbXMiOjE3MDAwMDA2MDAwMDAsInJlcXVlc3RfaWQiOiIwMUhGN1lBVDAwMDAwMDAwMDAwMDAwMDAwMSIsInNjb3BlIjp7ImVwb2NoIjo3LCJraW5kIjoiaGVhZCIsIm93bmVyIjoicmVzZXJ2ZWQ6cHJlZnJvbnRhbC1jb3JlIiwicmVmIjoiSCJ9LCJzZWNyZXQiOnsiaW5jYXJuYXRpb24iOiIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE0OSIsImtpbmQiOiJhZ2VudF9hcGlfa2V5IiwibmFtZSI6ImtleSJ9LCJ1c2UiOnsiaG9zdCI6IngudGVzdCIsImxvY2F0aW9uIjoiaGVhZGVyOlgtQXBpLUtleSIsInBhdGhfcHJlZml4IjoiL3JlcG9zL2EifSwidiI6ImNrLXNlY3JldC11c2Utc3RhdGVtZW50L3YxIn0",
    )];
    let card = StatementSet::decode(items)?;

    for statement in card.statements() {
        // Show everything the body says, in your own words.
        match statement.body() {
            Body::AgentSecret(asked) => {
                assert_eq!(asked.secret.name, "key");
                if let Destination::ApiKey { rules, .. } = &asked.destination {
                    // Host, port and path: the port is part of what the person allows.
                    assert_eq!(rules[0].text(), "x.test/repos/a");
                }
            }
            // A kind this app has no page for: ask for an answer on another device.
            _ => {}
        }
        // Offer exactly the durations of the statement.
        assert!(statement.durations().contains(&Duration::Hour));
    }

    // When the person presses the button: the computer's time, not the phone's.
    let issued_at_ms = 1_700_000_000_000;
    let device = Device::Pairing("11111111111111111111111111111111");
    let envelope = Envelope::secret_use(&card, &[0], Duration::Hour, device, issued_at_ms)?;
    let _sign_this = envelope.bytes();
    let _send_this = envelope.b64url();
    assert_eq!(envelope.sha256(), "7bcd68a3ec5698ad9c9d11e0efa1d67ef7e7aa6ee18c56d963d5f6b18014f180");
    Ok(())
}
```

Vault access has a card and an envelope of its own: read it with
`Statement::decode_b64url` and build with `Envelope::vault_access`.

Read a recovery transfer with `Statement::decode_b64url`. Show each signed
computer name beside its id from `RecoveryTransfer::short_ids`; never use a
display name for routing. Build the envelope with `Envelope::recovery_transfer`,
using the sending computer's fresh served time, then sign its exact bytes.
`RecoveryTransferAnswer::decode_b64url` reads the envelope and checks that it
names the statement and fits its time window. It does not check the signature,
the route that answered, or whether the sending computer's clock has reached
the deadline.

A `grant` card's `local_statement_b64url`: decode it with
`Statement::decode_b64url` and turn it into a set with `StatementSet::from`.

A local use names `LocalProgram::Sudo`, `LocalProgram::Ssh` or
`LocalProgram::File`. For sudo and SSH, read `command` from the matched variant
and `workdir` from `LocalUse`. For `File`, say that the program gets the saved
password itself on standard input and that the app cannot check what it does
with it. Show `run.path`, then `run.file` if present, and show each line from
`run.argument_lines()` separately (show “none” for no arguments). Use `run.name()`
in the title. Don't show the checksum. These paths and arguments are already
checked for invisible characters; still make hidden characters in `purpose`
and `expects` visible as for sudo. Offer only Allow once and Don't allow. Add
the app feature `secret-program-input` to `clientFeatures` when your app can
show this card. If an app cannot show any case, it must only let the person
decline.

## Rules

1. A statement's bytes stay as they were given; they are hashed, never written again.
2. Readers are closed: anything unknown, missing or not canonical refuses the whole card.
3. An unknown `v` is its own error, `UnknownVersion`: send the person to another device.
4. Durations come from the statement, never from a list in the app: vaults differ in what they offer.
5. The vault accepts `issued_at_ms` only within 120 seconds of its own clock. Build the envelope when
   the person presses the button, not when the card opens, with the computer's time (`servedAtMs`
   plus the time since), not the phone's. For a recovery transfer, read the card again after the
   system prompt and go on only if it is still open and its time isn't over.
6. Commands, folders, purposes and names come exactly as the vault wrote them. Make control,
   direction and zero-width characters visible before you draw them; otherwise a command can look
   different from what runs. Recovery transfer names already have a stricter grammar: a reader
   refuses names that would need cleaning, rather than changing what was signed.
7. Show each rule of an API key with `Rule::text`: `nas.home.example:8443/api`,
   `[2001:db8::1]/v1`. A page that shows only the host hides which port the person allows.

The crate doesn't sign, holds no keys, and uses neither the network nor a clock.
It gives facts, not sentences: the words on the page are the app's. Errors never
contain anything from the statement.

It reads secrets for a Fonso (`ck-secret-use-statement/v1` to `v4`), uses on one
computer (`ck-secret-local-use-statement/v1`, `v2`), secrets, saved keys and
connections for an automation (`ck-secret-flow-statement/v1` to `v3`,
`ck-secret-flow-credential-statement/v1`, `v2`,
`ck-secret-flow-connect-statement/v1`, `v2`), vault access
(`ck-vault-access-statement/v1`), and recovery transfers
(`ck-vault-recovery-transfer-statement/v1`). The consent contract is
[`consent-phone-v2`](https://github.com/cortexkit/cingulate/blob/main/docs/contracts/consent-phone-v2.md);
samples for other implementations are in
[`vault-statements-v1`](https://github.com/cortexkit/cingulate/tree/main/test-vectors/vault-statements-v1) and
[`vault-recovery-transfer-statements-v1`](https://github.com/cortexkit/cingulate/tree/main/test-vectors/vault-recovery-transfer-statements-v1).
