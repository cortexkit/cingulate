# Consent card applies-to marker

One synthetic `consent` card asks whether to install Alfonso on every computer
in a fleet. It has a decline default and is denied on expiry.

`file-request.json` sends `applies_to: "every_computer"`. The requester
`consent.get` reply returns `applies_to`; the operator `consent.get` reply
returns `appliesTo`. Phone and desktop do not name a single computer on this
card. They use the marker, not `scope`, to make that decision.

The bytes come from the Cingulate handler using a temporary store and fixed
clock. This is an additive corpus; earlier requester and phone corpora are
unchanged. See the [requester](../../docs/contracts/consent-requester-v2.md#which-computers-a-card-applies-to-0410)
and [operator](../../docs/contracts/consent-phone-v2.md#which-computers-a-card-applies-to-0410)
contracts.

From the repository root, regenerate or check the corpus with:

```sh
cargo run -p cingulate-vectors --example generate_requester_vectors --locked -- --applies-to
cargo run -p cingulate-vectors --example generate_requester_vectors --locked -- --applies-to --check
```

`SHA256SUMS` covers every file except itself, including this README.
