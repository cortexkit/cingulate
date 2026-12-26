# Recorded requests of a card that waits for a day

What the module that runs plugins' services really sends when a program of a Fonso asks,
ends without the answer, and the Fonso's next program asks the same: `filing.json`,
`detach.json` and `refiling.json`. `session` names the scope of the route; `null` is the
module's own route. `tests/late_answer.rs` sends them in this order.
