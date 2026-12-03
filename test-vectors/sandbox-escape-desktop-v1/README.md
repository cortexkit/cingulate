# Desktop sandbox-escape approval vectors, v1

These samples use the serving Cingulate handler with a fake daemon. The daemon
stamps the local caller as the verified Alfonso desktop app
(`operator_app: alfonso-desktop`) and scripts the computer's check. All sample
IDs, commands, and paths are invented. After each answer attempt, the test reads
the requester record with `consent.get` on the same route that the command
runner (the module that filed the card) used.

| Case in `cases.json` | What it shows |
| --- | --- |
| `run-once-confirmed` | The computer confirms; the desktop answer settles the card and the requester sees `run_once`. `operator_confirm` is the actual control request body sent to the daemon. |
| `run-once-declined` | The computer check is declined. The desktop receives `elicitation_sandbox_escape_approval_required` and the requester still sees a pending card. |
| `run-once-presence-unavailable` | The computer cannot confirm. The desktop receives the same refusal and the requester still sees a pending card. |
| `decline` | The desktop declines the card without requesting any computer check. |

Each management call records its method, parameters, and reply. `frame_type`
distinguishes `response` from `error`. `body` is the frame's JSON body, formatted
for reading but not otherwise changed.

These are release-build samples. Builds with `dev-local-operator`, as used on
the development Macs, add the development provenance to settled desktop answers:
`answeredDevice` in the desktop card and `answered_device` in the requester
record both contain the all-zero development device ID. Release replies omit
these members, so only default-feature builds byte-compare the served samples.

Allow at least **300 seconds** for the desktop `consent.answer` call: Cingulate
can wait up to 290 seconds for the computer's confirmation before it replies. See the
[requester contract](../../docs/contracts/consent-requester-v2.md#sandbox-escape-requester-0280).

Regenerate `cases.json` and `SHA256SUMS` from the repository root with default
features:

```sh
cargo run -q -p cingulate-vectors --example generate_sandbox_escape_desktop_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
