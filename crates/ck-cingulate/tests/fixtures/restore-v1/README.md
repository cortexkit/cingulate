# The restore handoff: examples

When a person brings everything back onto a new computer, the backup module (Engram) prepares
a private folder for each module, and the CortexKit service calls that module's own `restore`
command with it. These three files are Engram's examples of that contract, copied verbatim.
All ids and names are invented.

| File | What it is |
|---|---|
| `restore.json` | The description at the top of the folder. Paths are relative folders of the entries. A reader passes over members that it doesn't know. |
| `answers.jsonl` | Five separate last lines that a command can print, and one line of progress. |
| `manifest.json` | The member of `release-manifest.json` that says how a module is brought back. |
