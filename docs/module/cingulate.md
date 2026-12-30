# Approvals

When a Fonso needs your yes, Approvals asks you. You get a card that says who is
asking, what they want to do and which computer it affects. You answer it in the
Alfonso app, on your phone or on any of your computers. The Permissions page shows
what you have allowed for longer, and lets you take it back.

A Fonso is your long-lived AI partner. CortexKit consists of modules, each with a job
of its own: the Credential Vault keeps your keys, for example. When a Fonso needs
something that you haven't allowed, the module in charge asks you through Approvals.

## What it does

- **Asks you before something happens.** Approvals shows the card, records your
  choice and tells the module that asked. That module then goes ahead or stops.
- **Lets you answer from any of your devices.** You don't have to be at the
  computer that asked. Your answer goes back to it.
- **Shows your lasting permissions in one place.** The Permissions page lists what
  a Fonso, an automation or a module may do without asking again.

These modules can ask you:

| Module | What it can ask about |
| --- | --- |
| Browser and Computer Use | Browser or computer actions, use of a saved secret, and standing access. |
| Agent Foundational Toolkit | Reading or changing files, running commands (including outside the sandbox) and using a saved secret. It can also show instructions when macOS blocks a folder. |
| Service Connections | Actions through a connected service, changes to a GitHub bot's repository access, and standing access. |
| Credential Vault | Access to the vault, making a recovery passkey file, giving a recovery key to another computer, and permission to use saved keys or other secrets. |
| Connected Devices | Changes to a computer's CortexKit settings. These cards name "CortexKit settings" as the one who asks. |
| Automations | Installing an automation or package, and what to do when an automation needs a decision. |
| Agent Coordination | Installing an automation or package, and whether a module you installed (not one of CortexKit's own) may work in your chats. Allowing one asks you to verify it's you. |
| Fonsos and Projects | Installing plugins and packages from the catalog. |
| Spending Tracker | Spending requests, such as going over a limit or paying for media work. |
| Backup and Restore | Letting another computer join and read your backups. |
| Model Runner | General approval requests on behalf of a Fonso. |
| Voice and Media | General approval requests on behalf of a Fonso. |

Another program on your computer can also ask. The card then calls it "an unverified
local process", because CortexKit doesn't know it.

## How to use it

**Answer a card.** Open the card and check who is asking, what they want to do and
what each choice covers. It names the computer it takes effect on, or says that it
applies to every computer. You find open cards here:

- **On a computer:** click the colored **Approvals** button at the top right of the
  Alfonso app, or press ⇧⌘P (macOS) or Ctrl+Shift+P (Windows and Linux). The button
  is there only while something waits for you. A card also shows over the message box
  in the chat of the Fonso that asks.
- **On an iPhone:** tap the bell at the top right, then **Approvals**. A notification
  about a card opens it directly.

**Choose how long to allow it.** **Allow once** covers just this request. Some cards
also offer access for a set time, or until you revoke it. For a file, the lasting
choice names the folder that it covers, and in newer versions of the apps you can pick
a smaller or larger one. If you say no, only this request is refused. A **Don't
allow** rule, where a card offers one, also refuses later requests of the same kind.

**Verify it's you when asked.** Some choices ask for Touch ID, Face ID, Windows Hello,
a passcode or a password. Saying no never does. If the check fails or times out,
nothing is allowed, and you can try again while the card is open. You decide in the
[settings](#settings) whether everyday approvals ask for it, too.

**Revoke a permission.** Open the Permissions page, pick the permission and choose
**Revoke**. Removing a **Don't allow** rule loosens a restriction, so that asks you
to **Verify it's you**. You find the page here:

- **On a computer:** open **Computers** in the sidebar, choose the computer, then
  **Permissions**.
- **On an iPhone:** tap the menu button at the top left, then **Permissions**.

## Features

- **Cards that end.** Some cards have a deadline, others stay open until you answer
  or the module takes them back. A card that ends without an answer allows nothing.
- **Text that isn't kept.** Some cards let you read the content before you decide,
  such as an email. Approvals never saves that text. If Approvals restarts before you
  answer, the card closes, and the Fonso has to ask again.
- **Revoking while a module is off.** If a module isn't running, you can still revoke
  most of its permissions. The page shows **Revoke pending** until the module has started again and
  confirmed it.
- **Permissions for several computers.** Some permissions count on more than one of
  your computers. The card says on which, and you **Verify it's you** once to allow
  them. An app that is too old for that offers the choice for this computer instead.
  The Permissions page shows each computer, and you can revoke the permission on this
  computer or on all of them.

## Security

- **Only the Alfonso app can answer.** On this computer the CortexKit service checks
  that it's really the Alfonso app. A phone or another computer has to be paired with
  this one. Other programs can't answer a card.
- **A request can't pretend to come from somebody else.** The CortexKit service says
  who is asking, not the request itself.
- **Silence allows nothing.** Neither does a deadline that passes or a check that
  fails.
- **A Fonso can answer for its own worker.** When a worker asks to read or change
  files or to run a command inside the sandbox, the Fonso that started it can answer
  first, and can allow only what it may do itself. Otherwise the question comes to
  you.
- **Some approvals are signed by your device,** for example permissions for several
  computers and changes to settings. The module that acts on them checks the
  signature.

**What Approvals keeps on your computer.** One database with your open cards, the
revoked permissions that a module still has to confirm, and a short history of every answer, and its log files.
In a folder of its own it keeps one small file, `went-back.json`, by which it notices
that your CortexKit folder was put back to an older day. The
content of a card is deleted 24 hours after it closes. Two things stay: the requests to
read or change files and to run commands, and the history. For every answer, the history
says when it was given, for which Fonso, what was asked, what the answer was, and from
which device. The permissions that you revoked are in it, too. A command, a path or the
name of a saved secret can be in it, but never the secret itself. What you type into a
card and the emails and other texts that you only read before you decide are never in
it. The history stays on this computer and in its backups. The Alfonso app shows it
under **Permissions**, **History**, as soon as your version of the app has that tab. You
can delete it there after you **Verify it's you**; that also deletes the settled requests
to read or change files and to run commands. The log never holds the content of a card.
For each of your apps, Approvals also remembers which kinds of cards it can show, so that
a module doesn't send you a card that your app would hide. It deletes this when the app
hasn't looked for 30 days.

**Known limits.** Some cards need a newer version of the app; an app that doesn't know
a kind of card doesn't show it. A program that runs under your user account can read
the list of your permissions, but can't change it without asking you.

## Settings

Approvals has one setting. You find it in the Alfonso app under **Settings**,
**Approvals**. It counts at once, also for cards that are already open.

**Verify it's you for approvals.** Choose what it takes when you allow something
everyday, such as a website, a file or a command:

| Choice | What happens | Value in the file |
| --- | --- | --- |
| **Tap to approve** (the default) | One tap or click is enough. | `tap` |
| **Verify it's you to approve** | You also use Touch ID, Face ID, Windows Hello, a passcode or a password. | `tap_and_check` |

Saved secrets, your bots and everything else that always asks aren't affected: they
ask for the check either way. Saying no never needs it.

- **Safety levels:** Open and Balanced choose the tap, Careful and Locked the check.
- **Only you can change it.** The settings file of a project can't.
- **If Approvals can't read its settings,** everyday approvals ask you to verify it's
  you until it can.

If you prefer a file, write this into `~/.config/cortexkit/cingulate.jsonc` (on
Windows `%APPDATA%\cortexkit\cingulate.jsonc`):

```jsonc
{ "card_check": "tap_and_check" }
```

Each module decides by its own rules when it asks you. You manage lasting permissions
on the Permissions page.

## Commands

Run these in a terminal on the computer where CortexKit runs:

- `ck health cingulate` shows whether Approvals is working. `cingulate` is the name
  that commands use for it.
- `ck module logs cingulate` shows its log.
- `ck doctor` checks CortexKit for problems, Approvals included, and says what to do.

## Troubleshooting

- **A card doesn't show up on your phone.** Update the Alfonso app and look again, or
  answer on a computer. The card may also be closed already: answered on another
  device, taken back, or past its deadline.
- **The Permissions page can't show a module's permissions.** The module may still be
  starting. Wait a minute and open the page again. If it stays that way, run
  `ck doctor`.
- **A permission says "Revoke pending".** The module hasn't confirmed yet that it no longer counts. Start the
  module with `ck module start` and its name, then look at the page again. Until then
  the permission can still be in effect.
- **`ck health cingulate` says that Approvals can't open its database or can't save.**
  Until that is solved, no card can be filed or answered, and nothing is allowed. If the
  disk is full, free some space. If another program uses the database, close it.
  Approvals tries again by itself every 30 seconds at the latest, so you don't have to
  restart it.
- **`ck health cingulate` says that Approvals can't read its settings.**
  Everyday approvals ask you to verify it's you until it can, whatever you chose.
  Approvals tries again by itself. If it stays that way, run
  `ck module restart cingulate`.
- **`ck doctor` says that Approvals' store is missing, in use or wasn't checked.**
  "Missing" can mean that Approvals hasn't started yet on this computer. A stopped
  store is checked with its newest saved changes, even after a crash. "In use" means
  Approvals or another program is using the store right now, so the check left it
  alone. If the store couldn't be read without changing its files, restart Approvals
  with `ck module restart cingulate` and run `ck doctor` again.
- **`ck doctor` reports a newer or a damaged store.** For a newer one, run
  `ck upgrade`. For a damaged one, start with a new one. The permissions you've given
  stay, because the other modules keep them. Open requests and the history are gone,
  and a permission that still said "Revoke pending" has to be revoked again.

  1. Run `ck module stop cingulate`.
  2. Move `store.db` out of Approvals' data folder (see **Database** below), and
     `store.db-wal` and `store.db-shm` if they're there. Keep them until everything
     works again.
  3. Run `ck module start cingulate`.

  If you have an undamaged copy of `store.db` in a backup, put it into the folder
  before step 3, without the other two files.
- **You put the CortexKit folder or the whole computer back to an older day.** The
  Permissions page then says from when your permissions are: "Your permissions are
  from Sunday, 21:00. What you took away since then may count again." Press the
  button beside it to see what counts now, newest first, and revoke what you don't
  want. Nothing is stopped meanwhile, and what you revoked on all your computers
  stays revoked. If you don't see that line, look at the page all the same: an
  older version of the app doesn't show it yet, and Approvals can't notice a restore
  with a program that copies everything on the computer.
- **`ck doctor` warns about file permissions.** On macOS or Linux, run
  `chmod -R go-rwx` on the folder it names, so that other accounts can't read it.
- **`ck doctor` reports revoked permissions that wait.** They stop counting when the
  module runs again. Start each module it names with `ck module start`. If you have
  uninstalled it, you don't have to do anything.
- **`ck doctor` reports permissions that ran out before they were sent.** Your other
  computers couldn't be reached in time. Turn them on, and approve again when you're
  asked.

## For developers

- **Module id:** `cingulate`.
- **Database:** `store.db` (SQLite) in the module's data folder. It holds the open
  cards, the permission requests, the history of answers (table `answer_history`),
  what your apps can show (table `app_features`) and the mark of the
  last ten minutes (table `went_back`).
  macOS and Linux:
  `~/.local/share/cortexkit/cingulate/`, or `$XDG_DATA_HOME/cortexkit/cingulate/` if
  that's set. Windows: usually `%LOCALAPPDATA%\cortexkit\cingulate\`. The CortexKit
  service tells Approvals the folder.
- **Mark file:** `went-back.json` in `~/.local/state/cortexkit/cingulate/` on macOS and
  Linux (in `$XDG_STATE_HOME` if that's set), and in
  `%LOCALAPPDATA%\cortexkit-state\cingulate\` on Windows. It holds a number and a
  time. Approvals counts the number up at each start and every ten minutes, first in
  the database (table `went_back`) and then in this file. If the file is at least
  three ahead at a start, or gone although it was written before, the database is
  from an older day. On macOS, Time Machine leaves the folder out. If you delete the
  file, the Permissions page shows the line once for nothing.
- **Logs:** `logs/cingulate.YYYY-MM-DD.log` in the same folder, one file per UTC day,
  kept for 14 days. `ck module logs cingulate` shows them together with the output
  that the service captured. If the folder can't be opened, Approvals logs to that
  output only. `CK_LOG` in Approvals' environment changes the level (default `INFO`).
- **Settings:** the member `card_check`, `tap` or `tap_and_check`. The CortexKit
  service reads the file and tells Approvals the value. If that fails, the log says
  `settings can't be read` once with the cause, and `settings can be read again`
  when it works.
- **A module's permissions can't be read:** the log says
  `provider permissions.list failed` with the module's id, the cause and the time it
  took, and `provider permissions.list recovered` when it works again. A module that
  isn't ready is logged only if it still isn't a minute later.
- **Sign-in button on cards:** Service Connections (`reserved:plexus`) on its own
  route can put a button on a `consent` card that opens a service's sign-in again.
  Both capabilities are declared together: `consent-sign-in/v1` for `mcp` sign-ins
  and `consent-sign-in/v2`, which adds `google-workspace` and `slack`.
- **What `ck doctor` checks here:** a missing, in-use, newer or damaged store (a
  stopped store is read with its newest saved changes), revoked permissions that a module hasn't confirmed
  for more than six days, and shared permissions that ran out before they were sent;
  on macOS and Linux also whether other accounts can read the files. It doesn't
  start the module or change any files.
- **After a restart** the page can show and revoke the permissions of a stopped module
  only once that module has been read again.
