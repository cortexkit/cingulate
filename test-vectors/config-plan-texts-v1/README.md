# Settings cards that say in words what changes

The files come from the real Cingulate handler with a scratch store and a fixed
clock. `signature_b64url` is a placeholder, not a valid signature. All names and
settings are invented.

`config-plan-texts/v1` in Approvals' `capabilities.provides` says that a
`config_plan` filing may carry `field_texts` and `field_directions` beside
`config_plan`. An app reads them as `fieldTexts` and `fieldDirections` beside
`configPlan`. It declares nothing for them: every read here has
`clientFeatures: ["config-plan"]` only.

## Cards

| File | What it shows |
| --- | --- |
| `both-lists.json` | Two settings for the whole computer, with both lists. |
| `project-setting.json` | The second setting is changed for one project only. Its rows carry the `project_id` of the change. |
| `directions-only.json` | A filing without `field_texts`. The card has no `fieldTexts`, and the app shows the plan as before. |

In each file, `filing` is the request with its reply, and `operator_reads` has
`consent.list_pending`, `consent.get` and `consent.watch_pending` on the phone, a
paired Desktop and the local Desktop.

## `changed-in-place.json`: other words for the same plan

| Member | What it shows |
| --- | --- |
| `filings` | The same plan is filed twice under one `dedup_key`, the second time with other words. Both get the same id. |
| `open_page` | What a phone's `consent.watch_pending` sends meanwhile: two `changed` items for one card. |
| `list_now` | `consent.list_pending` afterwards: one card with the new words and no `replaces`. |
| `answer` | An approval. The signed statement says nothing about the words. |
| `requester_read` | The requester reads the statement, the signature and the lists as filed last. |

## `refusals.json`

One filing for each rule that a list can break. Each is refused with
`elicitation_invalid_request`, and no card is made. The message names the row by its
index and never quotes it.

Generate with `cargo run -p cingulate-vectors --example generate_config_plan_texts_vectors`.
Pass `-- --check` to compare the generated files and `SHA256SUMS`, or
`-- --output DIRECTORY` to write elsewhere.
