# Daemon fleet settings sample

`fleet-plan.json` is copied byte for byte from
`vectors/config-settings-v1/fleet-plan.json` in `subconscious` at tag
`config-settings-v1-v1.25` (commit `229edef6ce0c92bba87846f40ac122f18b3feeb9`).
Its bytes are unchanged from commit `0bd7997d306c4a834ffeb6412dc1d5bc78b942f5`.
It pairs a `config.plan`
request with the daemon's reply. The publish test signs the unsigned record
in that reply and passes it to `fleet.setting_publish`.

The show, status, and delivery samples are not inputs to the publish path.
`SHA256SUMS` records the checksum from the source directory's manifest.
