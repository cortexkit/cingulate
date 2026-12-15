# Served grant card vectors, v2.1

The same three cases as [`grant-card-v2`](../grant-card-v2/), but with the
vault's real GitHub action-group digests in place of the v2 placeholders.

These exchanges use the Cingulate handler with invented agents, devices, bots,
repositories and test-only signing keys. The
[grant payload contract](../../docs/contracts/grant-payload-v2.md) describes the
card and its expert view. Only the group digests and the mixed-row action come
from guard policy; everything else is still invented test data.

Source: claustrum tag `github-vocabulary-v1.2` (commit
`8fd89251b15bddfce51f230b4a972afe8988b967`), file
`test-vectors/github-vocabulary-v1.2/github-vocabulary.json` (sha256
`d7a8c441310bc43c378b39b5ac2cd5a402ba626e1fff92b4084ada41adf80064`).

Groups:

- `github.group.change`, label `Change`, effect `change`, digest
  `1b0fb441d397b9b93df118bc08be44421dae314d894d05b3c94d1d62e237dd52`
- `github.group.read`, label `Read`, effect `read`, digest
  `cf9159fb022a32fba92ac9d65e58adf4bbb9ad3aa08f67dc0d3bf0488ef50fd2`
- `github.group.send`, label `Send`, effect `send`, digest
  `aedca84995c6cc938d6b16b6bc73736219ed8662e0cdf860a9fb2ec3a08cdb21`

The mixed card uses the vocabulary's real GitHub action
`github.commit.check_runs` (`List checks on a commit`, effect `read`,
`definition_digest`
`ce310c7ef5212a8c72f74b8edde56e98794550b21ea99d4ee640669757539a07`)
in place of the v2 placeholder action.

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

Append `-- --check` to compare without writing. The same command checks both
`grant-card-v2` and `grant-card-v2.1`.
