# Sandbox-escape worker title vectors, v1

These are `consent.get` replies after the command runner (`reserved:aft`) files
a sandbox-escape card on a stamped worker scope. The Agent Coordination reply is
the [Mason sample](../../crates/ck-cingulate/tests/fixtures/worker-describe-v1/mason.json).
Cingulate uses only its title; the head agent is Lark, from the route stamp and
Cingulate's agent name lookup.

| File | What it shows |
| --- | --- |
| `operator-get.json` | A paired phone reads `subject.workerTitle` alongside `subject.viaWorker`. |
| `requester-get.json` | The filing scope reads `subject.worker_title` alongside `subject.via_worker`. |

Regenerate both sandbox-escape corpora and their checksums:

```sh
cargo run -q -p cingulate-vectors --example generate_sandbox_escape_vectors --locked
```

Append `-- --check` to compare without writing.
