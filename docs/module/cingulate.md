# Approvals

Approvals shows you a card when CortexKit needs a decision. A card says who is
asking, what they want to do and which computer it affects. You can answer in
the Alfonso apps on your phone or desktop. The Permissions page shows the rules
that stay in effect after a card closes. Its module id is `cingulate`.

## What it does

- **Keeps track of requests.** Approvals records your choice and tells the
  module that asked. That module decides what it can do with the answer.
- **Lets you answer from another device.** A card stays on the computer that
  filed it. You can answer from any of your paired devices that supports that
  kind of card. The app sends your choice back to the computer that asked.
- **Brings standing permissions together.** The Permissions page lists the
  rules that participating modules hold. See what a module, an automation or
  a Fonso (your long-lived AI partner) may do. Remove access you no longer want
  them to have.

These modules can file cards:

| Module | What it can ask about |
| --- | --- |
| Browser and Computer Use | Browser or computer actions, use of a saved secret, and standing access. |
| Agent Foundational Toolkit | Reading or changing files, running commands (including outside the sandbox) and using a saved secret. It can also show instructions when macOS blocks a folder. |
| Service Connections | Actions through a connected service, changes to a GitHub bot's repository access, and standing access. |
| Credential Vault | Access to the vault, making a recovery passkey file, and permission to use saved keys or other secrets. |
| Connected Devices | Changes to a computer's CortexKit settings. These cards name "This computer's settings" as the one who asks. |
| Automations | Installing an automation or package, and what to do when an automation needs a decision. |
| Agent Coordination | Installing an automation or package. |
| Fonsos and Projects | Installing plugins and packages from the catalog. |
| Spending Tracker | Spending requests, such as going over a limit or paying for media work. |
| Backup and Restore | Letting another computer join and read your backups. |
| Model Runner | General approval requests on behalf of a Fonso. |
| Voice and Media | General approval requests on behalf of a Fonso. |

A plain local program can also file a general request. The card calls it
"an unverified local process".

## How to use it

**Read the card before answering.** Open it in the Alfonso app. Check who is
asking, what they want to do and what each choice covers. The card names the
computer that filed it, or says it applies to every computer. That tells you
where the choice takes effect, not where you have to answer.

**Choose how long to allow it.** **Allow once** covers just the request in front
of you. Some cards also offer access for a set time or until you remove it.
Check the scope and duration before choosing lasting access. To say no to this
request, decline. A **Don't allow** rule, when offered, also blocks future
requests that match it.

**Verify it's you when asked.** Some choices need an extra check. Depending on
the device, you might use Touch ID, Face ID, Windows Hello, a passcode or a
password. Declining doesn't need this check. If the check fails or times out,
the approval doesn't go through. You can try again while the card is open.

**Check the Permissions page.** Look up a permission by the module that holds
it and check who it covers. Choose to remove it if you no longer want it. The
app asks you once to confirm the removal. Removing a **Don't allow** rule
loosens a restriction, so it asks you to **Verify it's you**.

## Features

- **Expiry and withdrawal.** If the card has a deadline, you can only approve
  it before that deadline. Some cards stay open until someone answers or the
  module withdraws them. The first outcome counts. A card that expires or is
  withdrawn gives no permission.
- **Temporary previews.** Some cards let you read the content before you
  decide, such as an email draft. Open the preview on the device you'll use to
  approve. Approvals keeps the temporary text only in memory. It never writes
  it to history or logs. If Approvals restarts before you answer, it withdraws
  the card because the text is gone.
- **Permission removals that wait.** If a module supports queued removals,
  Approvals can accept a removal even while that module is down. The module
  receives it when it starts again. Until it confirms, the page shows
  **Revoke pending**. Modules that don't support queued removals must be
  reachable when you remove a permission.
- **Permissions shared across computers.** Approvals can handle permission
  cards that your device signs for more than one computer. This is built into
  Approvals, but it is active only when the module that holds the permission
  switches it on. The Permissions page shows the status for each computer.
  For modules that support it, you can remove access on this computer or on
  all the computers covered by the permission. Removal on one computer does
  not prove it was removed on the others.

## Security

- **The CortexKit service identifies the requester.** It tells Approvals who
  filed the request and which Fonso, if any, the requester represents. Text
  submitted with a request can't set either identity.
- **Only the recognized Alfonso app can send your answer.** On this computer,
  the CortexKit service vouches that the connection comes from the desktop app
  it trusts. From another device, Connected Devices verifies that the phone or
  desktop is one you paired, and the service passes that on. An ordinary local
  program can't answer a card.
- **Some approvals are signed.** Your device signs an approval for a shared
  permission. Some other cards, such as a plan to change settings, also need
  a signed answer. The module that will enforce the decision verifies the
  signature. Recording an answer is not the same as applying the permission.
- **Silence gives no permission.** Until it is answered, the request has no
  approval. A timeout or failed check never counts as approval. When a worker asks
  to read or change files or to run a command inside the sandbox, the Fonso that
  started it can answer first, and can allow only what it may do itself. Otherwise
  the question comes to you.

**What it stores.** Approvals keeps cards, decisions and pending permission
removals in a local SQLite database. It also keeps signed shared permissions
waiting to be sent. It removes the contents of ordinary settled cards after
24 hours. Permission requests for a Fonso's tools are different: with the command,
the file paths, the reason and every note, they stay in the same database, and in
its backups, until you remove Approvals. The modules that hold standing permissions keep and enforce their own
rules. The temporary preview text is never in the database.

**Where it stores it.** The CortexKit service tells Approvals where to open its
database. In the standard layout, look under the CortexKit data home:

- **macOS and Linux:** `~/.local/share/cortexkit/cingulate/store.db` with the
  usual data home. If you set `XDG_DATA_HOME`, look under that folder instead of
  `~/.local/share`.
- **Windows:** usually `%LOCALAPPDATA%\cortexkit\cingulate\store.db`.

Logs live in `logs/` inside Approvals' module folder, one file per UTC day named
`cingulate.YYYY-MM-DD.log` (for example `cingulate.2026-12-22.log`), in the shared
CortexKit log format:

- **macOS and Linux:** `~/.local/share/cortexkit/cingulate/logs/` with the usual
  data home, or `$XDG_DATA_HOME/cortexkit/cingulate/logs/` when `XDG_DATA_HOME`
  is set.
- **Windows:** usually `%LOCALAPPDATA%\cortexkit\cingulate\logs\`.

`ck module logs cingulate` shows these log files together with the output that
the CortexKit service captured. `CK_LOG` in Approvals' environment changes the log
level (default `INFO`). Approvals keeps 14 days of log files.

On macOS and Linux, Approvals creates its data folder and log folder for the
owner only. Doctor checks the data folder and the database for group or other
read or write access on those systems. It does not check Windows file permissions.

**Known limits.** The Permissions page can only list rules from modules that
report them. For a stopped module that accepts queued removals, the page can
show and revoke rules from its last read since Approvals started.
A local program running as you can read the permissions inventory without
proving that you asked. That doesn't let it answer a card. Some cards need an
app that supports their specific approval type.

## Settings

Approvals has no settings of its own. Manage standing access on the Permissions
page. A module's own rules still decide what it asks you about.

## Commands

Approvals has no `ck` commands of its own. Use these CortexKit commands:

- `ck health cingulate` shows whether Approvals is ready, and if not, what helps.
- `ck module logs cingulate` shows its log.
- `ck doctor` checks the standard Approvals store without starting the module
  or changing the database. It checks for a missing or busy store, a database
  from a newer build, loose file permissions on macOS and Linux, stale
  permission removals and expired shared permissions that never went out. A
  full check also checks SQLite integrity. Doctor offers no automatic fixes
  for Approvals.

## Troubleshooting

- **A module's permissions can't be shown.** Check `ck module logs cingulate` for
  `provider permissions.list failed`. It gives the module id, cause and elapsed
  time without logging permission data or the provider's refusal message.
  A module that isn't ready is logged only if another read finds it still not
  ready at least a minute later. `provider permissions.list recovered` marks the
  first successful read after a logged failure.
- **A card never reaches your phone.** Open the Alfonso app and check for the
  card there. Make sure the app supports that type of card. An app without the
  right support won't show it, even if it shows other approvals. Update the
  app or try a paired desktop that supports the card. The requester may also
  have withdrawn it, or it may have expired.
- **A removal says "Revoke pending".** The module that holds the permission
  hasn't confirmed the removal. Start that module, then check the Permissions
  page again. For a shared permission, check the status of each computer. Don't
  assume the permission is gone while the removal is still pending.
- **Doctor says there's no store, or that it skipped the store.** No store can
  mean that Approvals hasn't started yet on this computer. While Approvals is
  running, Doctor skips the database checks rather than opening a live store. A
  crash leaves files that look the same. If Approvals isn't running, start it with
  `ck module start cingulate` and check again.
- **`ck health cingulate` says that Approvals can't open its database or can't
  save.** Until that is solved, no card can be filed or answered, so no request
  gets permission. If the disk is full, free some space. If another program uses the
  database, close it. Approvals tries again by itself, at the latest every 30
  seconds, so you don't have to restart it. Only a newer or damaged database
  needs you: see **Doctor reports a newer or damaged store** below.
- **Doctor reports a newer or damaged store.** For a newer store, run
  `ck upgrade`. If the integrity check fails, restore Approvals from
  **Backup & Restore** in the Alfonso desktop app, then run
  `ck module restart cingulate`.
- **Doctor warns about file permissions.** On macOS or Linux, run
  `chmod -R go-rwx` on the folder Doctor names to remove access for other
  accounts.
- **Doctor reports stale removals or expired deliveries.** It warns about
  removals that have gone unconfirmed for more than six days. Nothing is lost:
  Approvals keeps each removal and sends it again every day until the module
  confirms it, also when the message bus was missing meanwhile. Start the
  modules it names with `ck module start`. If you uninstalled a module, you
  don't have to do anything; the removal waits in case you install it again. If a shared permission expired before it
  could be sent, bring the computers online and approve again when asked.
- **Logs.** Run `ck module logs cingulate` to read Approvals' log. Approvals
  writes daily log files under `logs/` in its data folder (see **Where it
  stores it** above). If that folder cannot be created or opened, Approvals
  still starts and logs to stderr, which the CortexKit service captures;
  `ck module logs cingulate` reads that capture too.
