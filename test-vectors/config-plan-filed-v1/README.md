# Settings cards as Connected Devices files them

The other `config-plan-*` folders show single members with made-up plans. Here the filings
come from Connected Devices' own code, and Approvals' real handler answers them, with a
scratch store and a fixed clock. All names, ids and digests are invented, and
`signature_b64url` is a placeholder: Connected Devices verifies it, not Approvals.

| File | The card |
| --- | --- |
| `own-file.json` | One changed setting in a person's own settings file. |
| `service-settings.json` | One changed setting of the CortexKit service itself. Its rows have the module id `daemon`. |
| `project-file.json` | A project's settings file that a Fonso changed. The two answers and a note come with the filing. |
| `project-file-with-decline-does.json` | The same with `decline_does`, for a service that lists `config-plan-decline-does/v1`. |
| `own-file-with-decline-does.json`, `service-settings-with-decline-does.json` | The first two cards with `decline_does`: declining puts the approved contents back. The CortexKit service says so from 0.25.61 on. |
| `program-before-write.json` | A program applies its own change and waits for the answer. Nothing is written yet, so declining puts nothing back, and the card has neither a code nor a note. |

Each file has:

- `filing`: the request and its reply. None has a deadline, so the card waits.
- `operator_reads`: `consent.list_pending`, `consent.get` and `consent.watch_pending` on the
  phone, a paired Desktop and the local Desktop, for an app that declares `config-plan` and
  `config-plan-files`.
- `app_without_config_plan_files`: the card for an app that declares only `config-plan`. For
  the project's file it names what it can't show in `other_sections.not_shown` and offers
  only Decline.
- `answers`: both answers on each of the three routes, what the filer reads afterwards, and
  the entry in the history. Approve needs a signed statement, on every route. Decline needs none.

**Is it the same plan as in the service's own review?** Compare `configPlan.plan_digest`. The
card has no member for the computer: it is the one whose Approvals served the card.

Contracts: [apps](../../docs/contracts/consent-phone-v2.md#config-plan-approvals-0210),
[filer](../../docs/contracts/consent-requester-v2.md#config-plan-requester-0210).

Generate with `cargo run -p cingulate-vectors --example generate_config_plan_filed_vectors`.
