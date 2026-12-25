# The vault's row for starting test runs

`README.md`, `SHA256SUMS` and `cases.json` are copied verbatim from the credential vault's
samples `permissions-start-row-v1`. Links in its README point into that repository. Two
tests here use them: one removes each of a bot's two rows as an app does, and one sends
the recorded removals over the message bus and reads the recorded confirmations.
