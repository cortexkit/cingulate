# Daemon fleet settings sample

`fleet-plan.json` is copied byte for byte from
`vectors/config-settings-v1/fleet-plan.json` in `subconscious` at tag
`config-settings-v1-v1.30` (commit `552c4f92de59097d8b58b7c9055462443844a188`).
It pairs a `config.plan`
request with the daemon's reply. The publish test signs the unsigned record
in that reply and passes it to `fleet.setting_publish`.

The show, status, and delivery samples are not inputs to the publish path.
`fleet-plan-v1.25.json` preserves the earlier sample from tag
`config-settings-v1-v1.25` (commit `229edef6ce0c92bba87846f40ac122f18b3feeb9`)
for reproducible v1.2 vectors. `SHA256SUMS` records the fixture checksums.
