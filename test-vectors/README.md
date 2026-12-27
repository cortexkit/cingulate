# Recorded samples

Each folder holds requests and replies that went through the real handlers of
`ck-cingulate`, with made-up names and ids. Its own `README.md` lists the cases and
names the contract they belong to; `SHA256SUMS` has the checksum of every file.

**Replies.** On the wire, a successful reply is an object with one member: the handler's
answer under `result`. Many folders record only the handler's answer, for example under
`reply`; others record the whole object. So look for `result` before you compare a live
reply with a sample. A refusal never comes under `result`: it arrives as the call's error,
`{code, message}`, and the samples show it under `error` or as a file with `refusal` in
its name.

**Versions.** A release's tag, for example `v0.91.0`, fixes the exact bytes of every folder.
Up to 0.90.0 each folder that changed also got a tag of its own, such as `served-time-v1.1`;
these tags stay. On `main` a folder can change after a release, so pin a tag and not `main`.

**Commands in a folder's `README.md`.** They are as of the day the folder was recorded. Since then the tests
of `cingulate-vectors` moved into a few programs, one for each area, so on `main` a command
with `--test <old name>` ends with "no test target named". The old name is now a module:
look for `<old name>.rs` below `crates/cingulate-vectors/tests/`. Its folder is the
program, and also the first part of each test's name. For `--test requester_contract`:

```sh
cargo test --locked -p cingulate-vectors --test wire wire::requester_contract::
```

A few folders are rewritten by a test, with a variable `CK_EMIT_…=1` in front. Their test
needs its full new name, as in this command for `session-cards-v1`:

```sh
CK_EMIT_SESSION_CARD_VECTORS=1 cargo test --locked -p cingulate-vectors --test cards \
  cards::session_cards::quick_session_cards_offer_only_one_time_choices -- --exact
```

More tests of this kind are in `cards::answer_any_device`, `wire::consent_requester_astrocyte`,
`permissions_page::permissions_secret_fleet` and `secrets::`, there in `vault_access` and the
three modules whose names start with `desktop_` and that read a `CK_EMIT_…` variable. Check
that the output says `1 passed`: if you mistype the test's name, no test runs and nothing is
written, and the command still succeeds.

The commands with `--example` work unchanged, with two exceptions. For
`local-secret-cards-served` only the newest folder is still recorded; the ones before it
keep their bytes. And the three folders `basal-flow-install-cards-served-*` name a feature `ck-cingulate/dev-local-operator` that no
longer exists. Leave out `--features ck-cingulate/dev-local-operator`. That works for v1.1
and v1.2; v1 holds a request that Approvals refuses by now, so only its tag can rebuild it.
