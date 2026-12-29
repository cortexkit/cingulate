# cingulate

> [!WARNING]
> **Alpha.** Approvals is part of the CortexKit alpha, which is open to everybody. It works,
> but expect rough edges and changes between versions.

Cingulate is the permission-card module of the [CortexKit](https://github.com/cortexkit) stack.
When an agent or a module wants to do something that needs a person's approval, it files a
consent card with Cingulate. Cingulate stores the card, shows it on the surfaces where the user
can answer (a paired phone, or the desktop app here or on a paired computer), records the first
answer, and hands the
outcome back to the requester.

The name comes from the anterior cingulate cortex, the part of the brain that notices a conflict
before an action and holds the action until the conflict is resolved. This module does the same
thing: it records the decision while the requester holds the action.

## How it fits

```
requesters (agents' tools, modules, the orchestrator)
        │  consent/v1, over the subc daemon
        ▼
  ck-cingulate ──▶ answering surfaces: the paired phone (through Callosum) and the desktop app
        │
        └──▶ outcomes ──▶ the requester acts, or not
```

- **The subc daemon** supervises `ck-cingulate` as the module `cingulate` and carries every call.
  It stamps each connection with the caller's verified identity, and Cingulate reads requester,
  subject and answering surface only from that stamp, never from a request body.
- **Requesters** file cards through the `consent/v1` capability, not this module's id, so any
  implementation that serves `consent/v1` can replace it. Each card kind has a fixed list of
  principals allowed to file it.
- **The apps** answer. A phone, and the desktop app on a paired computer, reach Cingulate through
  Callosum, CortexKit's federation module; the desktop app on the same computer connects locally
  and is recognised by the daemon as the operator app. All three can also answer cards bound to a
  signed statement (secret use, flow installs carrying secrets, configuration plans), once they
  can show and sign that kind.
- **Recovery transfers.** Only the giving computer's named production phone or
  its named local Alfonso can read or decide a recovery-transfer card. Approvals
  records the signed decision; the Credential Vault verifies it and handles the key.
- **Presence.** Apps report short-lived activity through `presence/v1`, so the stack can route
  asks to the surface the user is on. Presence stays in memory and never grants consent.

## What it does

- **Cards.** A requester files a card: a title, a prompt, options, an optional expiry, and
  labelled facts. Option counts depend on the kind; informational macOS cards have none.
  Actionable cards default to a decline: silence, expiry, withdrawal or an error never grants.
  Wait timeouts and delivery errors can leave a card pending. The first answer wins, except
  that failed config-plan verification reopens the card for a new answer round.
- **Outcomes.** Requesters wait for a bounded time or read a cursor feed of settled cards. An
  orchestrator that filed a card for one of its agents turns the outcome into a notice for that
  agent itself. Cingulate also sends structured `session.notice` lifecycle deliveries, which
  can contain option labels, tool paths, notes and subject labels. Phone push notifications,
  unlike those session notices, carry pointers rather than card content.
- **Tool-permission asks.** When a worker agent's tool call needs permission, the ask goes
  first to its head (the agent that started the worker and directs it) and reaches the user
  only if the head escalates it.
- **Permissions.** Standing grants ("always allow") stay with the provider that enforces them.
  Cingulate lists and revokes them across providers through `permissions/v1`.

Cingulate renders nothing, does not retrieve vault secret values, and never decrypts sealed inputs. See
[SECURITY.md](SECURITY.md) for exactly what it defends and what it does not.
Releasing sealed inputs is logical deletion from live rows: SQLite WAL files, backups and
snapshots may retain the ciphertext bytes until overwritten.

## Repository layout

| Path | What it is |
|---|---|
| [`crates/ck-cingulate`](crates/ck-cingulate) | The module binary `ck-cingulate`: authorization, projections, the subc integration. |
| [`crates/cingulate-store`](crates/cingulate-store) | The durable card store (SQLite) and its lifecycle rules. |
| [`crates/cingulate-decode`](crates/cingulate-decode) | Closed wire decoding and fail-closed validation of requests. |
| [`crates/cingulate-vectors`](crates/cingulate-vectors) | Test-only: checks the handler against the wire vectors and generates them. |
| [`docs/contracts`](docs/contracts) | The wire contracts for requesters, the phone and desktop, presence and permissions. |
| [`test-vectors`](test-vectors) | Versioned, checksummed wire samples other components pin. All of their data is invented. |
| [`docs/STATUS.md`](docs/STATUS.md) | What is implemented, which tests prove it, and the known gaps. |
| [`docs/CHANGELOG.md`](docs/CHANGELOG.md) | Changes per crate version. |

[`docs/design.md`](docs/design.md) and [`docs/designs/`](docs/designs) keep the reasoning behind
the design; the contracts are authoritative.

Signed grant cards use [grant-payload/v1](docs/contracts/grant-payload-v1.md)
or [grant-payload/v2](docs/contracts/grant-payload-v2.md) for action groups.

## Build and test

You need only the stable Rust toolchain; every dependency comes from crates.io.

```sh
cargo build --workspace --locked
cargo test --workspace --all-targets --locked
./scripts/gate.sh        # everything CI checks: format, clippy, tests, vectors, independence
```

Nearly every test opens a store, and SQLite waits for the disk after each commit. On Windows
that makes the tests about three times slower. CI and `gate.sh` build SQLite without the wait;
for your own test runs, set this variable (never for a build that you want to use):

```sh
export LIBSQLITE3_FLAGS="-DSQLITE_DEFAULT_SYNCHRONOUS=0 -DSQLITE_DEFAULT_WAL_SYNCHRONOUS=0"
```

The tests run the module in process, and the live-daemon tests start a real subc daemon in
process over loopback, all with scratch stores under a temporary directory. Nothing touches a
real CortexKit installation.

Operator reads and answers require a stamped route of a paired phone or a paired
desktop, or the daemon-trusted desktop app on the same computer. Plain local programs can file cards but cannot answer
them; see [SECURITY.md](SECURITY.md).

## Install

Cingulate runs as a module under the CortexKit supervisor. Release binaries for macOS (arm64, x64),
Linux (x64, arm64) and Windows (x64, arm64) are published on this repository's
[releases](https://github.com/cortexkit/cingulate/releases) page, each zip with a SHA-256
sidecar, and are installed with:

```sh
ck setup cingulate
```

The macOS ZIP holds `Approvals.app` (with `ck-cingulate` in `Approvals.app/Contents/MacOS/` and
`THIRD-PARTY-NOTICES.md` in `Approvals.app/Contents/Resources/`); Linux and Windows ZIPs hold
the program and `THIRD-PARTY-NOTICES.md` at the top level. On macOS always copy the whole
`Approvals.app` folder, never the program file alone, because its signature names the app's
`Info.plist` and macOS refuses a program copied out of its app.

The macOS release requires **macOS 15 or newer**, the Linux release **glibc 2.28 or newer**.

Approvals requires **subc-core 0.25.37 or newer** to install. `ck setup` checks the
release manifest and refuses a Core version below that minimum.

Each release's notes and `release-manifest.json` name the minimum core. `ck-cingulate` is not
published to crates.io, so `cargo install` does not install it.

A version is built once. `gh workflow run release.yml --ref main` builds the packages of all six
systems, tests the same commit and publishes nothing; the files are in the run's artifact
`release-files`. After they have been installed and tested, the tag `v<version>` on that commit
publishes exactly these files, without building again.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the design-first process and the gate. Report
vulnerabilities privately as [SECURITY.md](SECURITY.md) describes.

## License

MIT; see [LICENSE](LICENSE).
