# Device-class harness strings

`harness.jsonl` holds the bind-identity harness string Callosum sets when it
opens a route for a paired device's call, one row per device class. The strings
have the production format, but every row is built from one fixed, invented test
key that belongs to no real device.

Each harness is the device class's prefix (`fed-phone:`, `fed-app:`,
`fed-sim:`, `fed-computer:` and so on) followed by a 32-character lowercase hex
device identifier. Without a federated scope, Cingulate treats a Callosum
route as an operator surface only when the daemon stamps the principal
`reserved:callosum` and the harness starts with `fed-phone:` or `fed-app:`.
The test `callosum_harness_vectors_mark_only_phone_and_app_as_operators`
(`crates/ck-cingulate/src/lib.rs`) binds each row and requires exactly the
`phone` and `app` rows to be operator surfaces.

The computer row's class is `computer`; older Callosum builds stamped `mac`,
which Cingulate still accepts.
SHA-256: `3a2eaf0cd47b051bd46f099beb6979d5b77f692193f187f312fecd26568160a4`.
If the harness format changes, replace the file and update the hash here and in
the test together.
