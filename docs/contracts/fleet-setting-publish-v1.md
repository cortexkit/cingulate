# Fleet setting publishing (`fleet-setting-publish/v1`)

Cingulate advertises `fleet-setting-publish/v1` in `catalog.list` and exposes
the unary management mutation `fleet.setting_publish`. An operator sends an
already signed setting to advance one setting's chain on the fleet hub. There
is no local queue: applying a delayed write could race an operator's newer one.

## Admission

Only the daemon-attested local Alfonso Desktop, a paired desktop (`fed-app:`),
or a paired phone can call the operation. Cingulate uses the daemon's route
stamp, as for grant approvals. Plain direct callers, modules and simulators
receive `elicitation_operator_required`. The request does not carry routing
identity. The signer is the fingerprint of the public approval key, not the
route or device fingerprint.

## Request

```json
{"method":"fleet.setting_publish","params":{"record_b64url":"<fleet-setting/v1 record>","payload_b64url":"<setting payload>","signer":"<approval-key fingerprint>","signature_b64url":"<signature>"}}
```

`params` is closed. All four members are required, and a fifth, `digests`, belongs
to [one signature for several settings](#one-signature-for-several-settings-0860). The byte strings use
unpadded base64url. Supply the canonical record from `cortexkit-fleet-records`
0.2 (at most 16 KiB) and the RFC 8785 canonical JSON payload (at most 64 KiB).
The payload is exactly `{"set": <value>}` or `{"clear": true}`. Its SHA-256
digest in lowercase hex must equal the record's `value_digest`. The signer
is exactly 64 lowercase hex characters; the signature decodes to 256 bytes or
a P-256 DER sequence of at most 72 bytes, as for grant approvals. A bad
request receives `elicitation_invalid_request` before contacting the hub.

Sign `cortexkit_fleet_records::signing_input(record, signer)` with the device's
approval key, using the crate's `Signer::Device` with that fingerprint.
Cingulate validates the request's shape and digest, not the signature.
Guards and daemons must verify the record before applying it.

### One signature for several settings (0.86.0)

When the person confirms several settings at once, the device can sign once for all
of them. Two things have to be true, otherwise the app signs each setting by itself:

- Approvals advertises `fleet-setting-list/v1` in `catalog.list`: it takes such a list.
- The CortexKit service of **every** computer of the person reads such a list (from core
  0.25.42 on). An older one refuses the setting, so that computer would keep the old
  value. Connected Devices says it in `callosum.fleet_computers_read`: `complete` has to
  be `true`, and every row of `computers` has to have `fleet-setting-list/v1` in `reads`.
  If that operation is missing, the answer is no.

1. Take the SHA-256 digest of each canonical record in lowercase hex, 2 to 64 of
   them, and sort them in ascending order.
2. Sign `cortexkit_fleet_records::list_signing_input(digests, signer)` once.
3. Call `fleet.setting_publish` once for each setting. Send its own
   `record_b64url` and `payload_b64url`, and every time the same `signer`, the same
   `signature_b64url` and the whole sorted list as `digests`.

Each setting is published and verified by itself: one that is `stale` doesn't stop
the others. A list that isn't in this form, or that lacks the digest of the
request's record, refuses `elicitation_invalid_request`. A single setting is signed
as above, without `digests`.

## Hub write and replies

The `fleet-records` bucket key is `setting.<subject_key>`, where
`cortexkit_fleet_records::setting_subject_key(record.subject)` derives
`subject_key`. The value is exactly the encoded signed container with the
payload embedded. A generation 1 record has no predecessor (`supersedes: null`)
and creates an absent key. A record with `supersedes` replaces only an entry
with that record ID. Each write is tied to the hub, the bucket and the entry's
revision that Cingulate read just before.

| Reply (`result`) | Meaning |
| --- | --- |
| `{"outcome":"published","record_id":"<id>"}` | The hub acknowledged the write, or the key already held exactly these bytes. An identical retry does not write another revision. |
| `{"outcome":"stale"}` | The key does not hold the expected predecessor (or is not absent for generation 1). Read the current setting before preparing another record. |
| `{"outcome":"refused","code":"record_conflict"}` | The key holds this record ID with different bytes. Cingulate does not overwrite it. |
| `{"outcome":"hub_unavailable"}` | The hub operation could not complete. Nothing is queued. An acknowledgement might have been lost; retrying the original bytes is safe. |

If the bucket was rebuilt or the computer moved to another hub after the read,
Cingulate doesn't write: it reads the key again and decides again. The hub can't
check the bucket and store the value in one step, so a replacement within that
one round trip can still be written to, and so can a hub that was restored from
a backup and has passed the entry's revision again. If the bucket can't be
identified, for example because the message bus module is too old to name the
hub, the reply is `hub_unavailable` and nothing is written. Each computer's
daemon still checks `supersedes` and `generation` and refuses a
record that does not advance its chain. A `published` reply does not mean any
computer has accepted or applied the setting.

See the [served vectors](../../test-vectors/fleet-setting-publish-v1/README.md)
for request and reply examples.
