# Settings cards as Connected Devices files them

The `params` of `consent.request`, copied verbatim from Connected Devices' samples. Its own
code built them from the CortexKit service's requests: a change in a person's own settings
file of a module, a change of the service's own settings (module `daemon`), and a project's
settings file, each without and with `decline_does`. In `program-before-write.json` a program
asks before it has written anything. All names, ids and digests are invented.
The generator of `test-vectors/config-plan-filed-v1` files them.
