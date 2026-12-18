# Local Alfonso Desktop config-plan samples

Each answer case records a filing by `reserved:callosum` and an answer to that
card from the real Cingulate handler, using a scratch store and a fixed clock.
The reader declares `clientFeatures: ["config-plan"]` in every answer.

| File | Route and expected result |
| --- | --- |
| `local-approve.json` | Verified local Alfonso Desktop with `ck-config-consent-local/v1`: records approve. |
| `local-decline.json` | Same route and statement kind: records decline. An unsigned decline is also allowed. |
| `paired-approve.json` | Paired phone with `ck-config-consent/v3`: records approve. |
| `paired-kind-on-local-route.json` | Verified local Alfonso Desktop with `ck-config-consent/v3`: refuses `elicitation_config_plan_required`. |
| `local-kind-on-paired-route.json` | Paired Desktop with `ck-config-consent-local/v1`: refuses `elicitation_config_plan_required`. |
| `capability.json` | The `config-plan-local/v1` entry in the manifest's `capabilities.provides`. |

The local route is daemon-stamped `direct` with `operator_app: alfonso-desktop`.
The paired routes are daemon-stamped Callosum phone and linked federated App
routes. Stamps are not part of the request body. Accepted cases include Callosum's
`consent.get` and `consent.await` reads: local records have `answered_surface`
and no `answered_device`; paired records have `answered_device` and no
`answered_surface`. Decode `statement` as unpadded base64url to read the
synthetic JSON. `signature_b64url` is a placeholder, not a valid signature.
These samples cover Approvals' routing check only. Connected Devices' verifier
samples are separate; an accepted answer here does not verify or apply a plan.

Generate with `cargo run -p cingulate-vectors --example generate_config_plan_local_vectors`.
Pass `-- --check` to compare the generated files and `SHA256SUMS`, or
`-- --output DIRECTORY` to write elsewhere.
