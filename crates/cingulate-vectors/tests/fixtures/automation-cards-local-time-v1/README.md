# Automation cards with local times, and one that came with a move

Requests as the module that runs automations files them, unchanged from its own recorded
samples. `tests/grants/automation_cards.rs` files them and reads and answers them from a
phone and from a desktop.

- `moved.json`: an automation that came to this computer with its Fonso. Its author has an
  id and no `scope`, because no request led to the card.
- `decision-*.json`: decisions about a run or an automation. The texts name times in the
  time zone of the computer, such as `2026-05-01 02:00 CEST`; the times in `flow_decision`
  are milliseconds.
