# Synthetic recovery passkey statements, v1

These are decoder fixtures, not a recording of the vault or phone. The IDs
are made up and the ML-KEM public-key bytes are a length fixture, not a key
to use for a recovery file.

Canonicalize the `statement` in `cases.json` as RFC 8785 JSON, then encode
those bytes as unpadded base64url for `statement_b64url`. The listed `sha256`
is over the canonical bytes. For each refusal, start with the unchanged
valid statement, apply only the entries in `set`, then canonicalize and
encode independently. `field` names the part that Cingulate refuses.

The vector tests also file the valid sample and exercise the real phone and
requester projections. See the [app contract][phone] for feature negotiation.

[phone]: ../../docs/contracts/consent-phone-v2.md#vault-recovery-passkey-approvals-0360
