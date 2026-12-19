# Desktop sandbox-escape approval vectors, v1.2

These samples use the serving Cingulate handler with a fake daemon. The daemon
stamps the local caller as the verified Alfonso desktop app
(`operator_app: alfonso-desktop`) and scripts "Verify it's you". All sample
IDs, commands, and paths are invented. After each answer attempt, the test reads
the requester record with `consent.get` on the same route that the command
runner (the module that filed the card) used.

Since v1 (`sandbox-escape-desktop-v1`), a service advertising
`sandbox-escape-card-presence/v1` prompts for local Desktop approval only when
the card was filed with `require_presence: true`. In v1, every local Run once
approval prompted even without the flag. The confirmation and refusal cases now
file the flag, and the tap-only and Always allow cases are new. Decline still
does not prompt.

| Case in `cases.json` | What it shows |
| --- | --- |
| `run-once-confirmed` | The computer confirms; the desktop answer settles the card and the requester sees `run_once`. `operator_confirm` is the actual control request body sent to the daemon. |
| `run-once-without-presence` | Run once settles without "Verify it's you" because the card has no presence flag. |
| `always-programs-confirmed` | The computer confirms with the fixed Always allow summary, and the requester sees `always_programs`. |
| `always-programs-without-presence` | Always allow settles without "Verify it's you" because the card has no presence flag. |
| `run-once-declined` | "Verify it's you" is declined. The desktop receives `elicitation_sandbox_escape_approval_required` and the requester still sees a pending card. |
| `run-once-presence-unavailable` | The computer cannot confirm. The desktop receives the same refusal and the requester still sees a pending card. |
| `decline` | The desktop declines the card without asking for "Verify it's you". |

Each management call records its method, parameters, and reply. `frame_type`
distinguishes `response` from `error`. `body` is the frame's JSON body, formatted
for reading but not otherwise changed.

These are release-build samples. Builds with `dev-local-operator`, as used on
the development Macs, add the development provenance to settled desktop answers:
`answeredDevice` in the desktop card and `answered_device` in the requester
record both contain the all-zero development device ID. Release replies omit
these members, so only default-feature builds byte-compare the served samples.

Allow at least **300 seconds** for the desktop `consent.answer` call when
"Verify it's you" is required: Cingulate can wait up to 290 seconds for the
person before it replies. See the [requester contract](../../docs/contracts/consent-requester-v2.md#local-desktop-sandbox-escape-answers-0510).

## Changes since the `sandbox-escape-desktop-v1.1` tag

`sandbox-escape-desktop-v1.2` changes the refusal message in
`run-once-declined` and `run-once-presence-unavailable` from "The computer's
check didn't confirm; the command didn't run" to "The command didn't run.
Verifying it's you didn't complete.", because the step before an approval is
now called "Verify it's you" everywhere the person sees it. The refusal code
and every other byte of `cases.json` are unchanged. This README now uses the
same name and links the requester contract's released section.
Regenerate `cases.json` and `SHA256SUMS` from the repository root with default
features:

```sh
cargo run -q -p cingulate-vectors --example generate_sandbox_escape_desktop_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
