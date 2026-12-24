# Quick-session cards served by Cingulate, v1

These samples use a scratch store at `now_ms: 10000`. Agent Foundational Toolkit
(`reserved:aft`) files on a daemon-stamped `head` owned by `reserved:prefrontal`
at `quick-session@7`, without `agent_id`.
The readers are a verified `alfonso-desktop` and a production phone on a paired
`reserved:callosum` route. Both declare support for the sandbox-escape card and
its usual lasting option.

| Files | Route and purpose |
|---|---|
| `{access,sandbox}-filing-{request,reply}.json` | AFT files a tool-permission ask and a sandbox-escape ask; the sandbox filing includes a project and worktrees. |
| `desktop-list-{request,reply}.json` | Desktop lists both pending cards. |
| `{access,sandbox}-{desktop,phone}-get-{request,reply}.json` | Desktop and phone read both kinds with no lasting option. |
| `{access,sandbox}-watch-created.json` | Desktop receives each new card on its `consent.watch_pending` subscription with the same features as list. |
| `{access,sandbox}-answer-lasting-{request,reply}.json` | Phone tries `allow_scope` or `always_programs` and gets `elicitation_choice_not_offered`; the card stays pending. |
| `{access,sandbox}-answer-once-{request,reply}.json` | Phone chooses `allow_once` or `run_once` and the settlement reply still omits lasting options. |

The session has no project, so `subject.label` of every card is `Quick session`. Until
0.78.0, the sandbox-escape cards had `reserved:aft` there; the older recording is under
the tag `session-cards-v1`. Since 0.80.0 the phone reads `requirePresence: false` on them,
because a tap is enough; without it, they are under the tag `session-cards-v1.1`.

Requests are complete management call bodies. Reply files contain the exact
handler response bytes, including answer refusals returned in `result`.
The test checks the exact file set, reply bytes and `SHA256SUMS`. To regenerate:

```sh
CK_EMIT_SESSION_CARD_VECTORS=1 cargo test --locked -p cingulate-vectors --test session_cards quick_session_cards_offer_only_one_time_choices -- --exact
```
