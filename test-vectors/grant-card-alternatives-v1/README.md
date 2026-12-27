# Grant-card alternatives v1

`cases.json` records the real Approvals handlers with synthetic canonical
records minted by `cingulate-grant`. The head is the agent making the request;
its workers are agents with that verified parent. The card offers the head an
hour or lasting access, lasting access including its workers, and two local
choices: Once and For a day.
Reordering the filing's alternatives does not reorder the options.

The paired phone, paired Desktop and local Desktop each answer all five
affirmative choices and decline in separate scratch stores. The paired routes
carry a signed envelope for the v4 fleet statement behind a local choice; the
trusted local Desktop carries only the choice. Requester reads show the chosen
container or the signed local envelope, as applicable. When the person cancels
a device check, the device sends nothing to Approvals, so there is no
cancellation exchange to record. A filer withdraws a pending phone card; its
subsequent get and its watch item show the withdrawal.

`without_an_hour` has the card that offers no hour at all: Once, For a day and the two
lasting permissions. Each case has the filing, the card as that route gets it, one
choice and what the requester then reads.

The refusal cases cover filing (including legacy or local-program statements),
signatures and local-envelope bindings. An older reader's list, get, answer and
watch do not expose the alternatives card.

The signed local choices use the SHA-256 fingerprint of the consent key, not
the pairing fingerprint. `once` expires 600,000 ms after issuance and `session`
86,400,000 ms after issuance.
One example simulates a vault refusing an otherwise well-formed signature,
then records the fresh filing and pending card through Approvals. All signing
keys and records in these examples are synthetic.

Regenerate from the worktree root:

```sh
cargo run -p cingulate-vectors --example generate_grant_card_alternatives_vectors --locked
cargo run -p cingulate-vectors --example generate_grant_card_alternatives_vectors --locked -- --check
```
