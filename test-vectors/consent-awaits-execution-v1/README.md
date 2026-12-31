# Whether a report on a yes is still to come

These are requests and replies from the real Approvals handler, filed in scratch stores
with a fixed clock. Names and device identities are invented.

After a yes, an app can say that it's waiting for the Fonso to act. That's true only while
the service that asked can still report what became of it. The card then carries
`awaitsExecutionUntilMs`, half an hour after the answer. Each entry of `cases.json` has the filing and the answer, and what
a phone reads at each step: `open`, `answered`, then `after_the_report` or
`half_an_hour_later`, and `after_the_session_ended`.

The app counts the time itself: it declares `served-time`, and the sentence ends when
`servedAtMs` plus the time since then reaches `awaitsExecutionUntilMs`. The member stays on
the card after that, as `half_an_hour_later` shows.

| Case | `answered` | Later |
|---|---|---|
| `reported` | `awaitsExecutionUntilMs` | `execution: "executed"` |
| `command_outside_the_sandbox` | `awaitsExecutionUntilMs` | `execution: "executed"` |
| `session_ended_before_a_report` | `awaitsExecutionUntilMs` | `execution: "approved_not_executed"`, `executionReason: "session_ended"` |
| `programs_always_allowed` | neither member | neither member: a report may come here, but nobody promises one |
| `declined` | neither member | neither member |
| `a_service_that_never_reports` | neither member | neither member: what became of it isn't known here |

Regenerate or check from the workspace root:

```sh
cargo run -p cingulate-vectors --example generate_awaits_execution_vectors --locked
cargo run -p cingulate-vectors --example generate_awaits_execution_vectors --locked -- --check
```
