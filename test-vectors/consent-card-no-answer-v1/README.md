# Consent card no-answer text

One synthetic `flow_decision` card shows why the default label and the effect
of silence can differ. The default option is `keep_disabled` and expiry is a
denial. Only an explicit “Keep disabled” stops the filer's background checks.

`file-request.json` sends `no_answer` with the card. The requester `consent.get`
reply returns `no_answer`; the operator `consent.get` reply returns `noAnswer`.
The bytes come from the Cingulate handler using a temporary store and fixed
clock. This is an additive corpus; earlier requester and phone corpora are
unchanged. See the [requester](../../docs/contracts/consent-requester-v2.md#no-answer-display-text-0400)
and [operator](../../docs/contracts/consent-phone-v2.md#no-answer-display-text-0400)
contracts.

From the repository root, regenerate or check the corpus with:

```sh
cargo run -p cingulate-vectors --example generate_requester_vectors --locked -- --no-answer
cargo run -p cingulate-vectors --example generate_requester_vectors --locked -- --no-answer --check
```

`SHA256SUMS` covers every file except itself, including this README.
