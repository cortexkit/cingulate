# The history of answers (0.78.0)

What an app gets from `consent.history`: the answers given on one computer, newest
first, with the permissions the person gave or removed and the denials they lifted. Cingulate declares `answer-history/v1` in `capabilities.provides`. The rules
are in [History of answers](../../docs/contracts/consent-phone-v2.md#history-of-answers-0780).

Entries come from the real handler, with a fixed clock. The calls for the history
and to give, lift or remove permissions are recorded. Card filings and answers
are not.

| Story | File | What it shows |
|---|---|---|
| `first page` | `pages.json` | `answered_by: "person"`, `limit: 4`: the four newest answers of the person. `next_before` says that older ones follow. |
| `next page` | `pages.json` | The same with `before`. |
| `last page` | `pages.json` | One entry and no `next_before`. |
| `answered by a Fonso` | `pages.json` | `answered_by: "fonso"`: Cedar allowed one request of its worker and declined another. |
| `one agent` | `pages.json` | `agent_id: "agent-marble"`: only what was asked for Marble. |
| `rarer members` | `members.json` | One entry for each member that the pages above don't show, see below. |
| `found by a Fonso it was for` | `members.json` | `agent_id: "agent-marble"` with `answered_by: "person"`: the vault's card for Cedar and Marble. |
| `a declined question` | `removed.json` | `permissions.revoke` that the person declined on the phone. It has no entry. |
| `removed on this computer` | `removed.json` | A permission of Cedar, removed from the phone. |
| `removed on all computers` | `removed.json` | A permission that counts on two computers. The outcome is `pending` until the vault has confirmed it. |
| `a removed "Don't allow"` | `removed.json` | Removing a denial asks for "Verify it's you", so its entry has `answeredBy.verified`. |
| `the removals` | `removed.json` | The three entries of kind `permission_removed`. |
| `a plugin switch` | `given.json` | A permission with a display name for one agent, sent from the desktop app. |
| `installing from the Catalog` | `given.json` | Two plugins for two agents, sent by the Catalog's service. |
| `without names` | `given.json` | A permission that shows the subject ID. |
| `taking back one denial` / `taking back two denials` | `given.json` | The phone lifts shared denials; the history shows their sentences. |
| `a permission and a lift` | `given.json` | One call adds both kinds of entry. The name of the lifted denial's subject comes from the call. |
| `the permissions given and denials lifted` | `given.json` | One page of `permission_given` and `denial_lifted` entries, with the names of agents and computers. |
| `a declined check` | `deleted.json` | `consent.history_delete` without the phone's `userPresence`: refused, and nothing is deleted. |
| `deleted` | `deleted.json` | With it: all 11 entries go. |
| `the list after deleting` | `deleted.json` | One entry says that the history was deleted, when and from which phone. |
| `nothing answered yet` | `empty.json` | An empty list, without `next_before`. |
| `a wrong parameter` | `refusals.json` | Each is refused with `elicitation_invalid_request`. |
| `not an app of the person` | `refusals.json` | A simulator, a module, the orchestrator and a program in a terminal are refused with `elicitation_operator_required`. |

The entries of the three pages, by `summary`:

| Entry | What it shows |
|---|---|
| `Secret weather-key, …` | The vault asked for a lasting permission for the computers Studio and Laptop, declined. `subject` is the vault, and `about` names Cedar, whom the permission is for. The names of Fonsos and computers are filled in when the page is read. |
| `Run: rm -r old-plans` | A quick session asked: `subject.quickSession`, no `agentId`. |
| `Change /Users/zoe/garden/plan.md` | Allowed for this task on the computer itself: `answeredBy.surface` is `operator_app`, without a device. `choice.standing` is `true`. |
| `Change the planting board` | Marble asked from the paired computer Laptop: `subject.federated`. |
| `Use 2 saved secrets` | Only one was allowed, for a day: the other one is in `refused`, and `choice.answer` is "Allowed in part". |
| `Send email with Gmail` | An email that was sent once. Its addresses and text were in the temporary preview, so they aren't here. |
| `Open the garden forum?` | Birch was deleted since. `names` lacks its id, and `subject.label` has the name from then. |
| `Run a command outside the sandbox` | A worker asked: `subject.viaWorker` and `subject.workerTitle`. |
| `Open your seed orders?` | Allowed on the phone after "Verify it's you": `answeredBy.verified`, with `device`, `deviceName` and `deviceKind`. |

The entries of `rarer members`:

| Entry | What it shows |
|---|---|
| `2 permissions for 2 Fonsos, …` | One card for two Fonsos: `about` has both ids, and `names` their names. |
| `Send an email` | `target.id`, the catalog name of the plugin, for its picture. |
| `Install Garden Planner` | `picked`: what was ticked in the two lists. |
| `Publish the garden plan?` | `shortened`: the long facts end in "…". |
| `Open the weather page?` | Answered on a phone that was unpaired since: `deviceRemoved`, still with the last `deviceName` and `deviceKind`. |

In `facts` and `details`, `code: true` marks a command: see `Run: rm -r old-plans` and
`Run a command outside the sandbox` on the pages.

Each file is `{"case": "...", "steps": [...]}`, and every step is one call:

- `story`: the first column above. Several refusals share one.
- `route`: who called. `phone` is a paired phone, `computer` the desktop app on the
  computer itself.
- `clockMs`: the computer's clock at the call.
- `request`: the request envelope `{"method": ..., "params": ...}`.
- `reply`: `{"result": ...}`, or `{"code": ..., "message": ...}` for a refusal.

All names, paths and ids are invented. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_answer_history_vectors --locked
```

Append `-- --check` to compare without writing.
