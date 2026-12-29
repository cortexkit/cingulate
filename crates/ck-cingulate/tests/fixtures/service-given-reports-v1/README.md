# Recorded reports of permissions given

`reports.jsonl` has one `permissions.report_given` call per line, as Service Connections
sends them after real presses: a plugin switched on from a phone, a tool server added from
a paired computer, two rules of the person's own, a rule that also counts on other
computers, and access given in the terminal, once
without and once with “Verify it's you”. All names and ids are invented.
`tests/module/history_given.rs` files them in order and reads the history.
