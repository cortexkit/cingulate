# Served grant card vectors, v2.2

The three vault cases from [`grant-card-v2.1`](../grant-card-v2.1/),
re-recorded with the carrying record's `issuer` corrected to the payload's
`issuer` (`claustrum` for `keep-existing-37-rows` and `use-one-repository`,
`plexus` for `use-mixed`), plus served reply-recovery cases through the real
handler. Everything else stays as in v2.1, but the records are re-signed since
the record bytes change. `v1`, `v2` and `v2.1` are byte-identical.

`v2.1` and earlier carry a 32-hex machine id (`1000…0`) in `record.issuer`
that real guards refuse (`issuer_invalid` / `payload_mismatch`); the fleet
record's `issuer` is the minting guard's module id and must equal the
payload's `issuer`. Readers should use v2.2. `grant-payload-v2.1` stays
current: the payload decoder's record facts carry no `issuer` field, so no
payload set changes.

Like v2.1, the vault cases use the vault's real GitHub action-group digests in
place of the v2 placeholders. These exchanges use the Cingulate handler with
invented agents, devices, bots, repositories and test-only signing keys. The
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

The first three cases in `cases.json` are the v2.1 cases re-recorded:
`keep-existing-37-rows`, `use-mixed` and `use-one-repository`. They record the
pending list, get and watch replies with both `grant-card` and
`grant-card-groups`, the approval, and the requester's signed container, as
described in the v2.1 README. The generator asserts
`record.issuer == payload.issuer` for every valid filing in v2.2, so the
samples cannot drift back to the machine-id issuer.

## Reply-recovery cases

Eight additional cases cover reply recovery for a v2 card
(`use-one-repository` with the vault digests, filed by `reserved:claustrum`)
and a v1 card (the `grant-card-v1` main card's filing: the `plexus` notes
grant with `requester_ref: notes-setup-1`, `dedup_key: notes-setup` and
`expires_in_ms: 60000`). All use `record.issuer == payload.issuer`
(`claustrum` for the v2 card, `plexus` for the v1 card). Each card is filed
fresh in its own store, so each recovery case has its own `el_1`.

Each version is exercised on both desktop operator routes, modelled the way
the existing v1 `file-claustrum` and `file-cerebellum` cases model them:

- `paired-desktop`: daemon-stamped `reserved:callosum` with harness
  `fed-app:<device>` (the paired Alfonso Desktop route).
- `local-desktop`: the verified unscoped `operator_app: alfonso-desktop`
  route (the local desktop).

For each version and route there are two cases, one per outcome:

- `v2-use-one-repository-paired-desktop-approve`
- `v2-use-one-repository-paired-desktop-decline`
- `v2-use-one-repository-local-desktop-approve`
- `v2-use-one-repository-local-desktop-decline`
- `v1-main-paired-desktop-approve`
- `v1-main-paired-desktop-decline`
- `v1-main-local-desktop-approve`
- `v1-main-local-desktop-decline`

V2 recovery uses `clientFeatures: ["grant-card", "grant-card-groups"]` and
real test P-256 signatures over the fleet-record signing input. The paired
desktop uses test scalar `[9; 32]`; the local desktop reuses the existing
`use-one-repository` scalar `[8; 32]`, so its signer and signature match that
case's signer. Each sample includes the test signer's uncompressed P-256 SEC1
public key. V1 recovery uses `clientFeatures: ["grant-card"]` and the same
synthetic shape-only signatures as the existing v1 approvals (P-256 DER shape
with signer `56…` on the paired desktop, raw 256-byte RSA with signer `67…`
on the local desktop) to exercise shape checks, not signatures a guard would
trust. V1 computer names use the named `callosum.computers_read` fixture, like
the v1 main case; v2 computer names stay unknown, like the v2.1 cases.

Each recovery case records, in order:

1. `file`: the `consent.request` filing.
2. `operator_get_pending`: operator `consent.get` while pending (shows
   `state: pending`).
3. `answer`: the successful answer (`approve` with `grantSignature`, or
   `decline` with no signature). V2 declines carry no `grantSignature` and
   succeed; v1 already had a decline in its own corpus.
4. `operator_get_answered`: operator `consent.get` after the answer (shows
   `state: answered` with the chosen `answeredChoiceId`).
5. `approve_retry` (approve cases only): the identical approve re-sent with
   the same `grantSignature` bytes after a successful approve. Cingulate
   returns `ok: true` with `alreadyAnswered: true`, not a conflict, on both
   versions and both routes.
6. `conflict_decline_after_approve` (approve cases) or
   `conflict_approve_after_decline` (decline cases): the conflicting choice
   after completion. Decline after approve, and approve (with a signature)
   after decline, both return `ok: false` with `code: conflict`, and the
   returned card keeps the first outcome. This matches the general answer
   rules in `consent-phone-v1.md` and the grant-card section of
   `consent-phone-v2.md`.
7. `requester_get`: the requester's `consent.get` after the outcome. After
   approve it carries `answered_choice_id: approve` and the signed
   `grant_container_b64url` (the original record and payload bytes plus the
   approval signature); after decline it carries
   `answered_choice_id: decline` and no container.

No production code changed to obtain these results; the vectors record what
Cingulate actually returns.

```sh
cargo run -q -p cingulate-vectors --example generate_grant_card_v2_vectors --locked
```

Append `-- --check` to compare without writing. The same command checks
`grant-card-v2`, `grant-card-v2.1` and `grant-card-v2.2`.
