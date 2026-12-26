# Bring Approvals history back from a backup

Stop Approvals before bringing its data back. The command adds missing answers to the history. It keeps the
answers that are already there, and shows the old computer's name where an answer would otherwise say it came
from this computer. It does not bring back cards, notices, outboxes, app features or settings. Nobody is waiting
for the old cards, and another module could do something twice if it read an old yes again.

On the same computer, Approvals also queues the newest permission removals to go out again, including removals
already on this computer. Sending a removal again leaves permissions granted after it in place. The Permissions
page says when the backup read the store. On a new computer, the history comes back but the removals do not.

## Calls

```text
ck-cingulate restore <folder> --check [--run <id>] --json
ck-cingulate restore <folder> [--run <id>] [--replace] --json
ck-cingulate restore --undo <undo folder> [--run <id>] --json
```

The folder is a prepared `engram-restore/v1` handoff for `cingulate`. The `cingulate/store` entry names the
folder containing the backup's `store.db`. The command does not change the backup. A check counts the answers
without changing the history. `--replace` is accepted but does not replace the store. This version refuses
calls with `--run` until it can ask the CortexKit service to confirm the run.

Before opening the store for a restore, the command copies its database files to the private undo folder named
in the handoff, or to `undo-cingulate` in the handoff folder if none is named. Repeating the restore leaves the
first complete copy there. Undo puts back that copy without opening the present database. If there was no
store before the restore, undo removes the new one. An incomplete undo copy leaves the present store alone.

## Answers

Progress and the final answer are lines of JSON on standard output. The answer's `result` and `code` are
`would_place`, `placed`, `undone` or `nothing` on success (exit 0). `comes_back` counts new answers and, on
the same computer, new removals. `here_now` counts answers already there. `needs_bytes` estimates the room
needed for the undo copy. A `placed` answer gives the path in `undo`.

A refusal is `result: "refused"` with an English `sentence` and one of these codes (exit 1):

| Code | Meaning |
|---|---|
| `in_use` | Approvals still holds its store open. |
| `other_module` | The backup folder is for another module. |
| `folder_unreadable` | The handoff or the backup cannot be used. |
| `update_required` | This version cannot read the backup's store. |
| `no_room` | There is not enough room on the disk. |
| `no_destination` | The store's location cannot be found. |
| `here_unreadable` | The present store or the undo copy cannot be used. |
| `run_unknown` | The service has not confirmed the run. |

A wrong call prints usage on standard error and exits 2, without a JSON answer.
