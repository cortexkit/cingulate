# Bring Approvals history back from a backup

Stop Approvals before bringing its data back. The command adds missing answers to the history. It keeps the
answers that are already there, and shows the old computer's name where an answer would otherwise say it came
from this computer. It does not bring back cards, notices, outboxes, app features or settings. Nobody is waiting
for the old cards, and another module could do something twice if it read an old yes again.

If the handoff has no `computer`, or one without a `machine_id`, the answers come back all the same (0.92.0;
earlier versions refuse with `folder_unreadable`). Without a `name`, the history calls it "an earlier computer".
Such a handoff can't have `this_computer: true`. In a run, the source must be the one in the plan that the person
confirmed: `this_computer` must be equal. If it is false, `computer.machine_id` must be `lost.machine_id`, or both
must be missing. Otherwise the command refuses with `folder_unreadable`.

On the same computer, Approvals also queues the newest permission removals to go out again, including removals
already on this computer. Sending a removal again leaves permissions granted after it in place. The Permissions
page says when the backup read the store. On a new computer, the history comes back but the removals do not.

## Calls

```text
ck-cingulate restore --here [--run <id>] --json
ck-cingulate restore <folder> --check [--run <id>] --json
ck-cingulate restore <folder> [--run <id> | --replace] --json
ck-cingulate restore --undo <undo folder> [--run <id>] --json
```

The folder is a prepared `engram-restore/v1` handoff for `cingulate`. The `cingulate/store` entry names the
folder containing the backup's `store.db`. The command does not change the backup. A check counts the answers
without changing the history. With `--run`, the command first asks the CortexKit service whether the person
confirmed this run and which step is next (since 0.90.0; 0.89.0 refuses every call with `--run`). It waits up
to 20 seconds for the answer. If the service doesn't confirm the step, is too old to know the question (before
0.25.55) or doesn't answer, the command changes nothing, refuses with `run_unknown` and gives the reason on
standard error. The [shared restore contract](https://docs.rs/crate/cortexkit-restore/0.1.6/source/CONTRACT.md)
defines the handoff, the call, the answers and what the service must confirm.

`--here` says what a restore would find on this computer and changes nothing. While Approvals runs, a local
program can ask the same with a direct `restore.here {}` query. A restore deletes no answers, so
this is only their number. If SQLite can't read the store that is here or finds damage in it, or if the database is
missing and its write-ahead log still holds changes, the row is `{"what": "unreadable"}`. Then the backup takes its place: a restore with `--replace` puts the damaged files
into the undo folder and starts a new store with what the backup has. Without `--replace` it changes nothing
and refuses with `would_delete`. In all other cases `--replace` makes no difference.

If the running program can't open its store for another reason, `restore.here` is refused with `here_unreadable`,
and `causes` beside `refused` says why. Before that it waits up to five seconds for a store that is still being
opened (0.90.0).

Before opening the store for a restore, the command copies its database files to a private undo folder.
If the handoff names an undo folder for a restore by hand, it must not contain `taken-back/`. If it names none,
the command uses the first of `undo-cingulate`, `undo-cingulate-2`, and so on that has no `taken-back/`.
Repeating a restore before undo keeps the first complete copy.

Undo keeps everything that was here meanwhile. It copies the present database files to `taken-back/` in
the undo folder and syncs them before putting back the old files. It does not open the database. If there
was no store before the restore, there is none after undo, but the displaced files are still kept. An undo
can be resumed if it was interrupted. Until then, the database itself is missing: it is the last file put back,
so Approvals can't start with one that lacks its newest changes. After it finishes, repeating it leaves any new writes alone. An empty
undo folder or an incomplete copy from before placement leaves the present store alone.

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
| `would_delete` | The present store cannot be read, and `--replace` is missing. |
| `here_unreadable` | The present store or the undo copy cannot be used. |
| `plan_changed` | The run's plan did not name the unreadable store here. |
| `run_unknown` | The service has not confirmed this step of the run. |

A wrong call prints usage on standard error and exits 2, without a JSON answer.
