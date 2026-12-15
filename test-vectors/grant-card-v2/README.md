# Served grant card vectors, v2

These exchanges use the Cingulate handler with invented agents, devices, bots,
repositories and test-only signing keys. The
[grant payload contract](../../docs/contracts/grant-payload-v2.md) describes the
card and its expert view. Group digests are placeholders, not guard policy.

`cases.json` shows a 37-row migration card and a one-repository use card filed
by `reserved:claustrum`, and a mixed actions-and-groups card filed by
`reserved:plexus`. It records the pending list, get and watch replies with
both `grant-card` and `grant-card-groups`. An older reader with only
`grant-card` cannot list, get or answer these cards; its watch only sees a
later version 1 card. The migration card is approved on a paired phone; the
other two cards are approved on the local desktop. The requester gets the
signed container, with the original payload and its approval signature. Each
sample includes the test signer's uncompressed P-256 SEC1 public key.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_card_v2_vectors --locked
```

Append `-- --check` to compare without writing.
