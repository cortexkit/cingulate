# Who changed a setting, and what the two answers do

These samples come from the Approvals handler with a scratch store and a fixed
clock. The names, ids and settings are invented. The signature is a placeholder.

`config-plan-authors/v1` in `capabilities.provides` means a settings filing can
carry `changed_by` and `answer_words`. An app gets `changedBy` and `answerNote`
beside `configPlan`. The custom labels are in `options`. The app only needs to
declare `clientFeatures: ["config-plan"]`.

| File | What it shows |
| --- | --- |
| `two-changes.json` | A tool changed one setting. The other file changed while a worker's command ran, and somebody or something else also changed it. List, get and watch on the phone and both desktop routes show the rows. |
| `a-change-without-authors.json` | The third change has no row. The app says nothing about who made it. |
| `approve.json`, `decline.json` | Both answers serve the labels and note. History records the label that the person pressed. |
| `unchanged.json` | A second filing knows less about the same plan. The card, its id and the list revision stay the same. |
| `added-in-place.json` | A card that had neither member takes both. The watch sends the same id with the new fields. |
| `refusals.json` | Invalid rows, labels or notes, and either member on a consent card. No card is made. |

Generate with `cargo run -p cingulate-vectors --example generate_config_plan_authors_vectors`.
Pass `-- --check` to compare the files and `SHA256SUMS`, or `-- --output DIRECTORY`
to write elsewhere.
