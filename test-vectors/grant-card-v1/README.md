# Grant card served vectors

`cases.json` records `consent.request`, operator list/get/watch/answer, and the
filing guard's get/await/answer-feed replies from the real Cingulate handler.
Record and payload bytes use the published fleet record and grant payload encoders.
The seeded clock is `1800000000000` ms. The main filer is `reserved:plexus`;
the issuer-mismatch and unauthorized cases override that route. Phones are
paired, but the daemon does not attest that their builds are production builds.
The paired desktop, local Alfonso Desktop
and simulator use distinct daemon route stamps.

`computers_read` carries the sample `callosum.computers_read` exchange. Reads
with the lookup refused still return a card with unknown computer names. The
watch streams start with a reread; the watch without the feature emits no grant
card or ID after that. The requester receives a signed container on approval,
but not on decline. The P-256 and RSA examples use synthetic signatures to
exercise shape checks, not signatures that a guard will trust.

Regenerate with `cargo run -p cingulate-vectors --example generate_grant_card_vectors --locked`.
Pass `-- --check` to compare the live replies and SHA256SUMS to these files.
