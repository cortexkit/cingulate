# Grant payload and card vectors, v2.1

The same four cases as [`grant-payload-v2`](../grant-payload-v2/), but with
the vault's real GitHub action-group digests in place of the v2 placeholders.
All agents, accounts, devices and repositories are still invented. The
[contract](../../docs/contracts/grant-payload-v2.md) defines the signed bytes
and the card. These vectors do not check record signatures, group membership,
or whether a guard would allow the grant. The `grant-payload-v2` folder is
unchanged and keeps its placeholders.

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

The mixed rows use the vocabulary's real GitHub action
`github.commit.check_runs` (`List checks on a commit`, effect `read`,
`definition_digest`
`ce310c7ef5212a8c72f74b8edde56e98794550b21ea99d4ee640669757539a07`)
in place of the v2 placeholder action.

| File | Content |
| --- | --- |
| `valid.json` | A one-row repository use grant, mixed and actions-only rows on one card, a 37-row bot and repository migration batch, and a version 2 payload with only actions-only rows. The renders include the expert view. |
| `refusals.json` | The carrying record facts, payload bytes and exact `{code, field}` for invalid inputs. |
| `SHA256SUMS` | SHA-256 of both JSON files and this README. |

Decode `payload_utf8` as a JSON string, then UTF-8 encode its value without
adding a newline. Pass `record` as the carrying record facts. For a valid
payload, render with the `renders` entry's `names` and compare the resulting
JCS bytes to the UTF-8 bytes of its `card_jcs` string.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_payload_v2_vectors --locked
```

Append `-- --check` to compare without writing. The same command checks both
`grant-payload-v2` and `grant-payload-v2.1`.
