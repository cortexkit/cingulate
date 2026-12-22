# Config-plan cards with settings files, a safety level and replaced settings

These samples record `files`, `safety_level` and `replaces_unreadable_settings`
in a `config_plan`. The real Cingulate handler produced them, using a scratch
store and a fixed clock. The filer is `reserved:callosum`. All names, ids,
folders and statements are invented.

An app that shows the three members declares
`clientFeatures: ["config-plan", "config-plan-files"]` and receives them as
filed. An app that declares only `config-plan` receives the same card without
them: `other_sections.not_shown` names the members left out, so the app offers
only Decline. Its `approve` is refused with `elicitation_invalid_choice` and the
card stays open.

| File | Contents |
| --- | --- |
| `phone-approve.json`, `paired-desktop-approve.json`, `local-desktop-approve.json` | A filing with all three members, including one `files` row for each `operation` and a safety level with both levels known; the list, get and watch reads on that route; the accepted approval; the watch item of the answered card; and the filer's `consent.get` and `consent.await`. |
| `phone-decline.json`, `paired-desktop-decline.json`, `local-desktop-decline.json` | The same with a decline. |
| `phone-without-feature.json`, `paired-desktop-without-feature.json`, `local-desktop-without-feature.json` | The same card for an app that declares only `config-plan`: its reads, the refused approval (`refused_approve`), the card still pending (`after_refusal`), and the accepted decline. The filer's reads still show the plan as filed. |
| `files-only.json` | A plan that contains only `files`, read by a phone with and without the feature. |
| `file-moved-between-folders.json` | One settings file that is gone from one folder of a project and accepted in another: a `removed` and an `adopt` row that differ only in `operation` and `folder`. |
| `replaces-unreadable-settings-only.json` | A plan that contains only `replaces_unreadable_settings`, read the same way. |
| `safety-level-custom-before.json`, `safety-level-unknown-before.json` | An ordinary settings change that also sets a safety level, with `old: "custom"` and with `old: null`, read the same way. |
| `refused-filings.json` | Filings that are refused with `elicitation_invalid_request`, each with a `name`. |
| `capability.json` | The `config-plan-files/v1` entry in the manifest's `capabilities.provides`. |

The filer sends the three members only to a service that lists
`config-plan-files/v1`. The routes are daemon stamps, not part of any request
body. Decode `statement` as unpadded base64url to read the synthetic JSON: it
has the same claims as for any other plan and none of the three members.
`signature_b64url` is a placeholder, not a valid signature.

Generate with `cargo run -p cingulate-vectors --example generate_config_plan_files_vectors`.
Pass `-- --check` to compare the generated files and `SHA256SUMS`, or
`-- --output DIRECTORY` to write elsewhere.
