# Changelog

A Fonso is what the CortexKit apps call an AI agent with a name and a memory of its own.

## Unreleased

- The history says when you let a Fonso only read with a plugin, and when you let it change things again. Service
  Connections brings that choice with a later version.

## 0.103.0 (ck-cingulate), 0.19.74 (cingulate-vectors)

- When you take away a permission on the Permissions page, its line in the history names what the permission was about,
  for example "Revoked · Speech and media keys · can read the secrets of 2 credentials in this group". Before, this stood
  only in the details. A service that had the permission is named as on the page, not by its id.
- When Approvals finds its database damaged while it runs, it leaves the files as they are at the end, so that nothing is
  lost that a repair could still read.

## 0.102.0 (ck-cingulate), 0.19.73 (cingulate-vectors)

- When the database of Approvals is gone and only its log is left, a restore from a backup says that the data here can't
  be read, and asks before it takes its place. Before, it counted no answers and went on.
- A restore that was cut off while it replaced a damaged database can be finished by running it again.
- When taking back a restore is cut off, Approvals can no longer start with a database that lacks the newest answers.

## 0.101.0 (ck-cingulate), 0.19.72 (cingulate-vectors)

- After you allow something, an app says that it's waiting for the Fonso only while a report can still come. On many
  requests none ever comes, for example for a saved password, and the sentence stood there for good.
- Approvals no longer says "approved, not executed" about a request whose service never reports what became of it.
- For developers: cards carry `awaitsExecutionUntilMs` after a yes.

## 0.100.0 (ck-cingulate), 0.19.71 (cingulate-vectors)

Not published on its own: 0.101.0 brings this to people.

- When you stop a Fonso while its request is open, the request can close and say that you stopped it. A yes that comes
  later allows nothing, and the Fonso isn't started again. This needs the next versions of the services and of your apps.
- When a permission is removed on all computers and one of them has left your account, the Permissions page still calls
  that computer by its name. Before, it was "Unknown computer" and the start of its id.
- The history names the service that asked, for example "Spending Tracker". Before, some entries said
  "reserved:astrocyte".
- For developers: `withdraw-person-stopped/v1`. `consent.withdraw` takes `reason: "person_stopped"`.
- For developers: `grant-card-batch-64/v1`. A card for keeping permissions holds up to 64 of them instead of 32.

## 0.99.0 (ck-cingulate), 0.19.70 (cingulate-vectors)

- The history says what a request warned you about, for example that you had removed this automation before.
- When a command in the terminal ends permissions for several keys at once, the history names each key and counts them
  right. Before, it showed one line without a name.
- For developers: `own-app-keys/v1`. The key book of Connected Devices can name the Alfonso of another computer, which
  counts for shared permissions. Approvals doesn't accept its key for an answer to a card.

## 0.98.0 (ck-cingulate), 0.19.69 (cingulate-vectors)

- Questions about files are short. The sentence names the file, its folder stands below, and "Always allow" names
  the whole folder that it covers. On Mac and Linux, `~` stands for your home folder.
- You can choose the folder that "Always allow" covers, in the apps that support it. It starts with the suggested one,
  for example the project around the file.
- An update of Approvals no longer takes half a minute while a question is open. The question stays open, as before.
- A yes with "Verify it's you" counts on requests that show a text to read first, such as an email or a plugin's call.
  It could fail with "This request changed", because the app had opened the text again after you entered your password.

## 0.97.0 (ck-cingulate), 0.19.68 (cingulate-vectors)

- If you list a program for a saved password, Approvals asks every time a Fonso
  wants to run it with that password. The card shows the program, its arguments
  and where it will run. You can allow that run once or say no. This needs the
  next versions of Credential Vault and of your apps.
  For developers: `secret-program-input/v1`, the app feature `secret-program-input`,
  `cingulate-statements` 0.5.0, and the `secret-program-input-v1` samples.

## 0.96.0 (ck-cingulate), 0.19.67 (cingulate-vectors)

- A question about your settings no longer says "this computer" on your phone or on another computer, where that was the
  wrong one. It says "Review the settings changes." and "CortexKit settings"; the app names the computer.
- For module developers: when a person gives a Fonso access to calendars, lists, groups or mailboxes, the history keeps the
  ability and a count, not their names. The contract and `history-given-v1` say so now.
- Approvals has a package for Macs with an Intel processor, `darwin-x64`, built and tested like the others. CortexKit
  can be installed on these Macs once every module that it needs has such a package.
- Approvals has CortexKit's new icon on macOS and Windows: the coloured brain on night blue.
- When a command in the terminal gave or revoked a permission and nobody was asked to verify it's them, the
  history says that a command did it and that it isn't known who ran it, instead of naming a person.

## 0.95.0 (ck-cingulate), 0.19.66 (cingulate-vectors)

- While you work at the computer, a question about a command outside the sandbox, a saved key or login, or your settings
  announces itself in Alfonso there first, like every other question. Your phones ring if nobody answers and you have
  left. Before, only the phones rang for these, even when you could answer on the computer. They still ring at once for
  a card that Alfonso on this computer can't show or can only decline.
  For developers: `phone_only` in the `escalated` notice follows the features that the app on this computer named last.
- The history can now show a permission you gave or a “Don't allow” you set on a module's page, even when there was no
  question to answer. It can also say where you pressed, for example “This computer”, when the module knows the place
  but not the device. For module developers: `permissions.report_given`, capability `history-given/v1`, and samples in
  `history-given-v1`. Apps can show the new `denial_given` entries and `answeredBy.place`.
- A device that you already trust can give your recovery key to a computer that you add: Credential Vault asks "Give the
  recovery key of Oak to Lake?", and only a phone that is paired with the giving computer, or Alfonso on that computer,
  gets the question, can say yes and has it in the history. No other device sees anything of it. It needs the next
  versions of Credential Vault and of your apps.
  For developers: the card kind `vault_recovery_transfer`, capability and app feature `vault-recovery-transfer`, the
  members `devices` and `local_desktop` of `consent.app_features`, samples in `vault-recovery-transfer-served-v1`
  and, for the vault, `vault-recovery-transfer-owner-v1`.
- For app developers: an answer to a card that Approvals doesn't know, or no longer has, is `not_found` whatever it
  carries. With `signature_b64url` or `statement` it was `elicitation_invalid_request`.

## 0.94.0 (ck-cingulate), 0.19.65 (cingulate-vectors)

- Apps can show on the Permissions page which permissions end together with another one, and which service or plugin a
  permission is for. After a removal on this computer the reply and the history name everything that ended with it.
  New optional members `ends_with_row`, `service` and `plugin` on a row and `ended` in a module's reply, new capability
  `permissions-linked-rows/v1`. Approvals takes out a link that isn't certain. What a removal does stays the same.
- When you remove several permissions at once and the disk is full in between, the page now says which ones are
  removed. Before, the whole removal looked failed. A removal that stops for another reason now says that it isn't
  known, instead of that nothing was removed.
- A card for a command outside the sandbox can carry a sentence of the service that files it, directly under the
  command: for example that only one program runs outside and the rest stays inside. New optional member
  `sandbox_escape.command_note`, new capability `sandbox-escape-command-note/v1`. Apps get it as
  `commandNote`: the phones show it already, Alfonso from the version after 0.2.2 on.
- The contract says which codes of a refused removal mean that nothing was removed.
- Add three settings cards to `config-plan-filed-v1`: two that say for certain that declining puts the file back, and
  one of a program that asks before it writes. The app contract says which words fit when a card doesn't tell.
- The contract says that a permission for a project belongs to the project and not to its folder's path: it follows a
  project whose folder moves, and another project at the old path doesn't get it.
- Newer shared libraries. On Windows, Approvals waits a moment when the service's pipe is busy at its start, instead of
  finding no service. Waiting for a removal's confirmation can't hang any more when the connection to Message Bus ends
  at that very moment.

## 0.93.0 (ck-cingulate), 0.19.64 (cingulate-vectors)

- The history can show an entry in the person's language also if its title is too long for one line, for example a
  permission of a bot for many repositories. The English title is still cut; `words.summary` has the whole sentence.
- Add `local-secret-cards-served-v1.4`: the cards for local passwords, SSH keys and Git sign-ins with their clearer
  English and the facts of every text.
- The app contract says what to show for a changed setting whose author has no `agent_id`, and that nobody is named for
  `files`.
- The app contract says why an app names the computer that asks also beside a Fonso's name: that Fonso can work on
  another computer.
- Whether a backup is the one that you confirmed for a restore is now decided by the check that all parts of CortexKit
  share: both have to name the same computer, or both this one (`cortexkit-restore` 0.1.8).

## 0.92.0 (ck-cingulate), 0.19.63 (cingulate-vectors)

- "For an hour" on the card for a saved key or login can start with your yes instead of the question, also
  when the card has waited for hours. It stays a permission that your other computers show and can revoke. It
  needs the next versions of Credential Vault and of all your apps (`grant.hour`, capability `grant-hour/v1`,
  feature `grant-hour`; `hour_grant` in `cingulate-grant` 0.6.8; samples in `grant-hour-v1`).
- `hour` in `local_choices` of a permission card is refused. No published vault has sent it.
- Restoring a backup brings the history of answers back also if the backup doesn't say which computer it is from.
  Before, that stopped the restore. If the backup names another computer than the plan that you confirmed, nothing
  comes back.

## 0.91.0 (ck-cingulate), 0.19.62 (cingulate-vectors)

- The history says some things more clearly in English: "For the project garden" where it said "For garden", which could be
  a Fonso's name; "Accept settings.json as it was then" where "Accepts …" sounded done even beside a "Not allowed"; and
  "files or folders" where both can be meant. The first one also stands on the permission's card. Older entries keep their
  words.
- A settings change with a part that no app can explain can't be approved any more, only declined. Apps have always
  offered just that; now Approvals itself refuses the yes, too. And a setting's name on such a card can't hide or turn
  around part of what you read. The settings card in `desktop-paired-vault-cards-v1` is one that can be approved now.
- A settings card can tell apps whether declining leaves the file alone or puts the approved contents back, without apps
  having to compare the English wording.
- Apps can show the history of answers in the person's language: an entry of `consent.history` gets `words` beside its
  English, for all of its texts or not at all. `causes-cingulate.json` lists the new phrases.
- The Permissions page passes through row `words`, even when a module has stopped. New removals and lifted “Don't allow”
  rules can also be translated in the history. Their new summaries separate parts with dots; existing entries and the
  “Verify it's you” questions keep their wording.
- A question from an automation on another of your computers says "automation" instead of "flow", as the apps do now.
- `test-vectors/automation-cards-v1` has today's cards for automations as phones and desktops get them.
- Apps can show the sentences of a saved "Don't allow" in the person's language: `deny_words` in `cingulate-grant` 0.6.7
  gives the facts behind each one, and `causes-cingulate-grant.json` lists its eight phrases. The English stays the same.

## 0.90.0 (ck-cingulate), 0.19.61 (cingulate-vectors)

- Cards for files and commands say more exactly what you give: "Always allow reading everything in orchard", "Until this
  worker ends, allow …". A worker without a name of its own is "One of Cedar's workers". For translations: in a card's
  `words`, every changed text has a new `code`, and an unchanged one keeps its own. `causes-cingulate.json` keeps the old
  ones as `retired`.
- Permission cards show "Covers" only beside a lasting answer. Elsewhere it looked as if "Allow once" gave more than this
  one request.
- The lasting answer for programs outside the sandbox can say "Always let these programs run outside the sandbox in this
  project". Only an app that declares `sandbox-escape-always-label` gets it: Alfonso 0.2.1 and older compare the older label
  word for word.
- A command inside the sandbox and a request that names no file offer only "Allow once" and "Don't allow". Nothing
  remembered a lasting answer to them. `allow_scope` from the person is refused with `elicitation_choice_not_offered`, also
  on cards that were open before the update; a lead can still send it for its worker, and it counts once.
- A permission is revoked, a "Don't allow" is removed: the history, the question before it and `ck doctor` use these words
  now, as the apps do. Entries that the history has already keep theirs. No wire name changes.
- The history also shows permissions that ended because you switched off a plugin or an ability, or removed a tool
  server. A module reports them with the new call `permissions.report_removed` (`history-removals/v1`).
- When a whole computer is brought back (`ck restore`), Approvals brings its history back as a step of that restore: it
  asks the CortexKit service whether you confirmed it. That needs CortexKit 0.25.55 or newer. (The text of the
  0.90.0 release says 0.25.52; the service got it later than planned.)
- `restore` on a computer on which Approvals has no database yet makes one that Approvals opens. Before, it belonged to the
  wrong owner, and Approvals stopped with "database ownership mismatch".
- `restore.here` waits up to five seconds for a database that is still being opened, for example right after Setup, and
  a refusal has the reason in `causes`.

## 0.89.0 (ck-cingulate), 0.19.60 (cingulate-vectors)

- Approval cards can carry the facts behind their English texts, so that an app can show the whole card in the person's
  language. New optional member `words` of `consent.request` and of the served card, new capability `card-words/v1`.
  Approvals also supplies these facts to apps for file, folder, command and macOS permission cards; the phrases stand in
  `causes-cingulate.json`.
- A settings card can say who was involved in a change and what each answer does.
- Approvals keeps the facts behind new history entries so they can be translated later.
- When something fails, Approvals also says why as a code from a published list (`causes-cingulate.json`), so that an app
  can say it in the person's language. The findings of `ck doctor` and the health report have such codes, too. Nothing
  that Approvals said before has changed.
- When a module doesn't remove a permission or can't show its list, the Permissions page gets the module's own
  reasons in the same form. Before, only a code came through, or an English sentence. A refusal in an ordinary reply,
  as Service Connections sends it, counts as a refusal now and no longer as unreadable.
- The history goes on naming a computer that you sold or unpaired. Before, an old answer could say "Unknown computer".
- Approvals can bring the history of answers back from a backup onto a new computer. An answer given on the old
  computer says so by its name. Cards and notices stay out, so nothing happens a second time because of an old yes.
  If Approvals' database on this computer is damaged, the backup can take its place, and the damaged one is kept. New
  command `ck-cingulate restore` and query `restore.here`. An undo keeps what was here meanwhile.
  See `docs/contracts/restore-command-v1.md`.
- A card on which you pick from a list can have two layers, for example your mail accounts and the mailboxes in them.
  New optional members `name`, `detail`, `in`, `stays_out` and `more` of an option in `card_picks`, new capability
  `card-pick-layers/v1`.

## 0.88.0 (ck-cingulate), 0.19.59 (cingulate-vectors)

- A card for a command outside the sandbox can say that the command couldn't be read in full: "AFT couldn't read every
  part of this command, so it may use files that aren't shown here." New optional member `sandbox_escape.partly_read`,
  new capability `sandbox-escape-partly-read/v1`, new card member `commandNote`.
- The sentence on a file card names the file and no longer says "1 path": "Cedar wants to read /example/plan.md". For
  several it says "3 files or folders in /example", and "change" instead of "write".
- Agent Coordination can ask which cards still wait, for example before it rings for an old one after a time offline.
  New operation `consent.open_cards`, new capability `consent-open-cards/v1`.
- When one approval covers several steps of a run, the history says "Allowed for this run" (option `allow_run`).
- Connected Devices can ask the person an ordinary question, for example whether a computer that comes back to the
  account may use its permissions again. A yes always needs "Verify it's you". New capability
  `card-requester-callosum/v1`.
- After a start of the computer, an open card no longer keeps saying "A Fonso wants to …" until you open the list
  again: when the Fonso's name can be read, Approvals lets the apps read the list once more. And a card keeps its
  name while Fonsos and Projects is being updated.
- When somebody puts the CortexKit folder back to an older day, for example with Time Machine, the Permissions page can
  say so: "Your permissions are from Sunday, 21:00. What you took away since then may count again." Approvals notices
  it with a small file outside that folder. New member `went_back` in `permissions.list_all` for readers with the
  feature `permissions-went-back`, new operation `permissions.went_back_seen`, new capability
  `permissions-went-back/v1`; samples in `permissions-went-back-v1`.

## 0.87.0 (ck-cingulate), 0.19.58 (cingulate-vectors)

New:

- "Always allow on eligible public sites" can count on all your computers with a tap, like the permission for
  one website, if your setting for everyday approvals is a tap (`everyday` in `cingulate-grant` 0.6.5).
- When you allow a saved login, the Fonso can sign in with it without asking a second time before it presses
  the button, and the card says so. The vault and all your apps have to know it first; until then, the browser
  asks twice as before. New capability `secret-sign-in/v1`; samples in `secret-sign-in-v1`.
- A service can read and close all the cards it filed, also when the chat they were for isn't calling it. So an
  "Always allow" that you give after the call has ended can be saved at once and shows on the Permissions page.
  New capability `consent-own-cards/v1`; samples in `consent-own-cards-v1`. Browser and Computer Use hears of its
  settled cards on the message bus (`event.cingulate.card_settled.v1.cerebellum`), as the other services do.
- When a Fonso's program ends while its question is open, and its next program in the same project asks the same, the
  open card goes over to the new one. You aren't asked twice, and your answer reaches the program that waits. New capability
  `consent-take-over/v1`; a sample in `consent-own-cards-v1`.

Cards and answers:

- When a Fonso asks for a file outside its project, the second button says what you allow and for how long: "Always
  allow reading in pictures", or "Allow reading in pictures until this worker ends". It said "Allow for this task",
  although a main Fonso keeps the permission, and for the whole folder, until you remove it.
- If you cancel "Verify it's you" for a tool request or a settings card, it's never allowed. Before, it was if your
  setting for everyday approvals changed to a tap in that moment.
- "For an hour" on the card of a saved key can count from your yes. Until now the hour ran while the card waited, so a
  late yes gave you less. It starts when the vault and all your apps know it. New capability `secret-hour/v1`; samples
  in `secret-hour-v1`; `cingulate-statements` 0.3.0 reads such statements.
- An answered card says whether the choice counts on all your computers or only on this one. Before, that
  depended on the app that showed the card, so a phone could say something else than the history.
- Sending the same answer again still works when another device shared the permission first, for answers
  given from this version on.
- The list of open cards waits at most half a second for names, even when it needs both Fonso and computer names.
- A macOS folder card that two sessions asked for stays open when the first one ends, and never shows the first
  Fonso's name for the second one.
- The notice of an open card follows its new deadline even when Approvals was already sending notices.
- After the computer's clock moves back, new cards no longer show old Fonso and project names for hours, and
  updates about the device you're using come at once.
- Approvals keeps checking for ended sessions even when earlier checks are slow.

History:

- When you give several permissions together, the history says which computers each one counts on.
- It says "Allowed in part" even when the list of what you left out didn't fit.
- It looks up all Fonso names of a page at once. Many Fonsos that are gone no longer hide the names of the others.
- When you remove a permission of a module you installed, it shows the module's id beside its name.
- It names what a permission is for exactly as the card did, so not with a name too long or invisible to show.
- A removal is in the history even if you close the page before the service has answered, and it is in it once,
  also if two pages ask for it at the same moment.
- After you delete the history, the name of a device doesn't come back through a late or repeated answer.

Removing permissions:

- Removing a permission no longer says it was already gone when the message bus is quicker than the service.
- A slow reply no longer puts a removed permission back on the list shown when its service is offline, and a
  removal no longer hides the other permissions that came with that reply.
- Removing permissions of several services together checks up to four services at once and asks for your
  device's name only once.
- If a permission ends while you prepare to confirm it, Approvals says that it changed, not that it's too large.
- The contract says when an app may announce "Verify it's you" for a removal: for a "Don't allow", not for
  an ordinary permission. Alfonso showed the hint for both, although nobody was asked.

Permissions for all computers:

- A late reply about a permission signed before no longer stops the newly signed one from being sent.
- A permission that you sign again just after its delivery deadline is sent. Before, the old one was kept,
  and neither arrived.
- A permission is no longer sent after its delivery deadline. Every computer would refuse it, while Approvals
  would count it as sent.
- After the clock is set back, an approved permission that waits for another try is sent within a minute.
- If the computer's clock was ahead when you allowed something, a removal now takes it away, also when its
  service was stopped at that moment or the removal is for all computers. Before, the permission looked newer
  than the removal and stayed.
- If you remove a permission on all computers and its service then goes back to an older version that can't do
  that, the removal stays open and is done after the next update. Before, it counted as done, and the permission
  could come back. The same holds if Approvals reads the older version's answer only after the update.
- If a removal on all computers failed and the service has the permission again, for example after a restore, you
  can remove it again. Before, Approvals only said so.
- A shared permission of a kind that this version doesn't know yet says, before you remove it, that it may also
  count on your other computers.
- A "Don't allow" for the use of a saved login also stops signing in with it.

For the services that ask:

- One answer with a signed permission that is missing or can't be read no longer stops the list of the others.
  It comes without its content, as it would after a day.
- An answer whose permission was signed again after its delivery deadline still comes with that permission.
- A service that took back the card of a saved key can ask for the same key again. Before, it got the withdrawn card
  until the vault's request ended, so the Fonso was refused without anybody being asked.
- When a Fonso asks for the same key again while the card waits, the answer comes back once and not twice.
- After a restore from a backup, a service misses no answer, even if the clock was set back as well or a reply
  gets lost. Approvals remembers how far each service has read. An answer can come a second time.
- `consent.get` by key finds a settings card that opened again, even if a newer one was withdrawn.
- If a restart of Approvals ends a card because its temporary preview is gone, the late notice to the chat says
  so (`withdrawn_reason`), so a Fonso knows that nobody took the request back.
- After the history was deleted, `consent.outcomes` still says until a day after a card was closed that it was.
- The key that a service files a card under goes together with the card's content, a day after it was closed.
  The keys of older closed cards go with this update, also from unused parts of the database file.
- `consent.app_features` refuses when Approvals can't save what an app has just named, instead of answering
  with an older list.
- A list page stays below 3 MiB even when an app names many features.
- Agent Coordination is only `reserved:prefrontal`. Its name until November 2026, `reserved:prefrontal-core`, is
  no longer accepted.

The store and releases:

- The first start prepares the store once (schema 44). An older version then refuses to open it.
- From this version on, going back can keep the database: a later version says in it whether this one can use it.
  Then no answer given since the update is lost.
- The help for a damaged store now says what works: start with a new one, your permissions stay. Before, it sent
  you to Backup & Restore, which can't put a service's data back into use yet.
- A card that a newer version filed no longer hides all other cards after the way back to an older version.
- Backup and Restore finds the Approvals database even when it has a name other than `store.db`.
- A problem report from `ck doctor` contains the log lines about the store, too. They were left out before.
- Publishing a release checks older builds too, not just the latest 100, before choosing the files to publish.

## 0.86.0 (ck-cingulate), 0.19.57 (cingulate-vectors)

- A module that waits for an app to be updated can say on which paired device
  (`name` in `consent.app_features`), for example an old phone in a drawer.
- When an answer reaches a Fonso after its call has ended, the message can say what was asked, such as
  `Use "github-token" for api.github.com` (`asked` in the `consent_answered` notice). A Fonso with two
  open cards couldn't tell which one was meant.
- The history now says "to" before an email address and "on" before a website
  ("Mail to anyone at example.org"). It said "in" before every place.
- Several shared settings can be confirmed with one signature (`digests` in
  `fleet.setting_publish`, `fleet-setting-list/v1`), so Windows asks only once. The CortexKit service
  has to read such a list first.
- A release publishes exactly the files that people have installed and tested. Before, the tag built
  them again.
- The samples of cards with several permissions (`grant-card-batch-v2`) have the card of Service
  Connections that asks whether plugin permissions of one computer count on the others, too.

## 0.85.0 (ck-cingulate), 0.19.56 (cingulate-vectors)

- "Allow again" for a "Don't allow" from a device whose clock was ahead says from what time it works
  (`dated_ahead`). Before, the app got something to sign that counted only hours later.
- The card for connecting one repository to a bot (`manifest_binding`) is gone. The vault files
  `grant` cards for that, and nothing filed the old one any more.

## 0.84.0 (ck-cingulate), 0.19.55 (cingulate-vectors)

- When you allow a saved key after the command that needed it has given up, the Fonso hears of it on
  every computer. So far that worked only where permissions count on all your computers. Code Tools and
  Browser and Computer Use have to tell Approvals that the call has ended, with their next versions.

## 0.83.0 (ck-cingulate), 0.19.54 (cingulate-vectors)

- Removing a permission no longer says that it was gone before, when the module had just removed it.
  Approvals now calls the module first and sends the stored removal over the message bus after that.
  Such a removal is in the history now, and the module's own message about it isn't lost.
- The permissions of one Fonso say so when a "Don't allow" for every Fonso stops one of them. Before,
  such a permission looked as if it counted, because the rule that stops it isn't in that list.
- A "Don't allow" for somebody at Yandex also counts for their address at ya.ru, yandex.com and
  the provider's other domains, and for a hyphen in place of a dot; one for somebody at Proton
  also counts at protonmail.ch.
- The samples of a removal that couldn't be confirmed on other computers (`permissions-fleet-v1`)
  use the code `signer_refused`. The old one, `signer_removed`, can't end a removal: a removal
  counts even if the device that signed it was removed later.

## 0.82.0 (ck-cingulate), 0.19.53 (cingulate-vectors)

- One "Verify it's you" can cover up to 64 permissions instead of 32, for example when you allow a
  plugin for all your Fonsos at once. Every computer needs `cortexkit-fleet-records` 0.2.5 for it.
- A removed permission stays on the Permissions page as "removed" for its time, and can still be
  removed on all computers, when another permission for the same Fonso and plugin exists.
- "Allow again" for a "Don't allow" that was said a moment ago tells the app to try again shortly
  (`record_not_ready`) instead of calling the row changed.
- Windows shows the program as "Approvals", with its version and an icon, for example in the
  Task Manager and in the firewall's question.
- The release requires subc-core 0.25.37: 0.25.36 doesn't recognize a macOS app of a module as
  CortexKit's own.
- A card with several permissions is approved with one signature for the whole card (`grantListSignature`) and
  no longer with one for each permission (`grantSignatures`). Such an answer is refused with a message that
  the app has to be updated; the card stays open. A card with one thing to sign stays as it was. An
  automation's install card with one key and one connection has two.
- Removed samples that showed the older form: `grant-card-batch-v1`, and `two-keys.json`,
  `fleet-mixed-flow-and-connection-batch.json` and `approve-refusals.json` from `flow-install-grants-v1`.

## 0.81.0 (ck-cingulate), 0.19.52 (cingulate-vectors)

- On macOS, permission windows and privacy settings now call the module "Approvals" instead of
  "ck-cingulate": the macOS release ZIP holds the program inside `Approvals.app`. The release now
  requires subc-core 0.25.36 on every system, and on macOS version 15 or newer.
- When you confirm a permission, your app can check that the new one allows exactly what the old
  one did: `permissions.prepare` also returns the old record (`confirms`); samples in
  `confirm.json` of `permissions-sign-v1`.

## 0.80.0 (ck-cingulate), 0.19.51 (cingulate-vectors)

- When a card offers to always allow something everyday, such as a plugin or one website, on all your
  computers, a tap can now be enough. Until now your device always asked you to verify it's you for that. It
  still does if you chose so in the settings of Approvals, if the card itself asks for it, or if one answer
  allows several things. It needs an app and a Connected Devices with a second key for taps. In
  `option-grant/v1`, `signing` can now be `"tap"`; samples in `tap.json` of `option-grant-v1`. Approvals
  declares `fleet-guard-tap/v1` and needs `cortexkit-fleet-records` 0.2.4.
- A phone can tell that a command from this computer needs only a tap: on a paired phone,
  too, a `sandbox_escape` card that needs no check now says `requirePresence: false`.
- `ck doctor` now checks Approvals' store after Approvals stopped or crashed, with
  its newest saved changes, instead of skipping it whenever files were left beside
  the database. It still skips the store while Approvals or another program is using
  it, and says so when the store can't be read without changing its files. A store
  that is too damaged to read is reported without `--full`, too.
- `cingulate-grant` 0.6.2: a "Don't allow" for one address or domain no longer stops mail to
  an address such as `jörg@example.com` at another domain.

## 0.79.0 (ck-cingulate), 0.19.50 (cingulate-vectors)

- The history now shows permissions you gave without a card, such as with a plugin
  switch or when installing from the Catalog. It also shows when you allowed
  something again by taking back a shared “Don't allow”. Capability
  `fleet-record-publish-names/v1`; samples in `given.json` of `answer-history-v1`.
- The Permissions page can show the full sentence for a shared “Don't allow”, also
  when it explains why a permission has stopped. Declares `permissions-sign-line/v1`;
  samples in `permissions-sign-v1`.
- A permission or a "Don't allow" can count for a project on a Windows computer, named
  by its folder such as `C:\Users\zoe\demo` or `\\server\share\demo` (`cingulate-grant`
  0.6.1). A refusal for a Windows project folder also counts when letters differ in
  upper and lower case. Samples in `grant-project-folders-v1`.

## 0.78.0 (ck-cingulate), 0.19.49 (cingulate-vectors)

- A module can find out whether your apps can show a newer kind of card before it files one. Until now such a
  card stayed hidden when an app wasn't updated yet, and nobody could answer it. New query
  `consent.app_features`, capability `consent-app-features/v1`; samples in `consent-app-features-v1`. For this,
  Approvals keeps for each of your apps which kinds of cards it can show, for 30 days after the app was last
  seen.
- A command card of a quick session without a project now says "Quick session" at the top, like its cards for
  files, and no longer the name of the module that filed it. Samples: `session-cards-v1.1`.
- New operation `consent.history`: the apps can show what was asked, who answered, when and from which device,
  also after a card's content was deleted, and which permissions were removed. The list of one Fonso also has the
  cards that a module such as the vault filed for it. `consent.history_delete` empties the list after "Verify it's
  you". Declares `answer-history/v1`; samples in `answer-history-v1`.
- A card can say which plugin or service it is about, so that the apps show the right picture: the new optional
  `target.id` holds the full catalog name, such as `@example/plugin-mail`. Declares `card-target-id/v1`; sample
  `target-id.json` in `phone-ordinary-cards-v1`.
- A card with a sign-in button ("Gmail needs more access") can name the Fonso that needs it, so that the apps
  show its name and picture. New filing member `asked_by` for Service Connections, with the capability
  `consent-sign-in-asked-by/v1`; samples in `consent-sign-in-asked-by-v1`.
- When you allow a saved secret after the Fonso has stopped waiting for it, the Fonso now hears of your answer,
  as with other cards. The vault marks the card with `consent.detach` (`consent-detach-vault/v1`); samples in
  `vault-late-answers-v1`.
- When you allow a command outside the sandbox from another of your computers, "Verify it's you" now comes
  only when the setting or the safety level asks for it, as on your phone and on the computer that asked.
  Until now it always came there.
- A saved API key can name another port than 443 or an IP address, such as a server in the home network.
  Approvals accepts such keys in permission cards and in the vault's statements, and shows the port and the
  address: "Sent only to nas.home.example:8443/api", "Sent only to [2001:db8::1]/v1". Keys without a port
  stay exactly as they were. New capability `secret-rule-port/v1`; samples in `secret-rule-port-v1`.
- `cingulate-grant` 0.5.0 and `cingulate-statements` 0.2.0 read these keys, and give apps the text for them.
- `cingulate-grant` 0.6.0 reads permissions for emails and websites, such as "anyone at example.com" or
  "example.com and everything below it", and payloads of a "Don't allow" that can count on all of a
  person's computers. It answers whether such a refusal covers a request, and gives every app the same
  sentence for a permission: "Cedar may send email with Gmail to anna@example.com." Contracts
  `deny-payload-v1.md` and `grant-payload-v1.md`; samples in `deny-payload-v1` and `grant-places-v1`. New
  capability `grant-places/v1`: the module that enforces such a permission waits for it before it files a card with one.
- An ordinary card can now offer permissions that count on all of a person's computers, not only on the one
  that asked: behind an option ("Always allow emails to …") and behind the entries of a list ("Which Fonsos
  may use Gmail?"). The device signs them with one "Verify it's you". Older apps show the card with a choice
  for this computer. Declares `option-grant/v1`; the new query `consent.picked_grants` says what the ticked
  entries sign. The new operation `fleet.record_publish` takes permissions that were signed without a card.
  Samples in `option-grant-v1`; `picked` in `cingulate-grant` builds the records.
- A settings card can say in words what changes: "Example Tools · Waiting time · 30 min → 2 h 15 min". Until now an
  app got only ids, paths and raw values. `config_plan` filings take `field_texts` and `field_directions` beside
  the plan, and apps read them as `fieldTexts` and `fieldDirections`. The person still signs only the plan. The
  history of answers uses the names, too. Declares `config-plan-texts/v1`; samples in `config-plan-texts-v1`.
- The Permissions page can confirm and allow again, for all computers. A permission that was given with a tap
  waits on a computer that asks for "Verify it's you", and the page shows it as waiting. A "Don't allow" that
  counts on all computers is on the page too, and ends when one of the person's devices signs for it. The new
  query `permissions.prepare` builds what the person signs, `fleet.record_publish` also takes
  `fleet-deny-lift/v1`, and `permissions.revoke` refuses a shared "Don't allow" with `lift_required`. A
  permission's `stopped_by` is left out when the row that it names isn't in the list. Declares
  `permissions-sign/v1`; apps declare the feature `permissions-sign`; samples in `permissions-sign-v1`.
- Approvals needs `cortexkit-fleet-records` 0.2.3.
- The first start after the update prepares the database once more (schema 43). An older version then refuses to
  open it, and its `ck doctor` says to run `ck upgrade`.

## 0.77.0 (ck-cingulate), 0.19.48 (cingulate-vectors)

- Approvals has its first setting: "Verify it's you for approvals" decides whether a tap is enough for
  everyday approvals, such as a website, a file or a command. It counts for every module that marks such a card
  with `everyday: true`. New: capability `card-check-setting/v1`, query `consent.card_check`, samples in
  `card-check-setting-v1`. While Approvals can't read its settings, the check is needed.
- Approvals keeps a short history of every answer: when it was given, for which Fonso, what was asked, what
  the answer was, and from which device. Until now a card's content was gone 24 hours after it closed. The
  history can name commands, paths and saved secrets. What a person types, temporary previews, scripts and
  signatures are never in it. It stays on the computer and in its backups. A page that shows it is coming.
- The first start after the update prepares the database once (schema 38) and takes over the answers that it
  still holds. An older version then refuses to open it, and its `ck doctor` says to run `ck upgrade`.
- A settings change can wait for the person without a deadline: `config_plan` may leave out `expires_in_ms`
  (`config-plan-no-expiry/v1`). Until now such a card ended after five minutes at the latest.
- When another setting is changed while a settings card waits, the new card names the ones it took the place of
  (`replaces`), on the card and in the notice to Agent Coordination. An open page can go on with the new card,
  and the phone needn't ring for every change.
- `consent.get` takes the `dedup_key` in place of the id (`consent-get-by-key/v1`). A requester that stopped
  between its filing and the reply can find its open card, or the answer that was given meanwhile. Samples for
  all three in `config-plan-waiting-v1`.
- The Permissions contract has `stopped_by`: a permission that a "Don't allow" covers completely names it, so
  that a page can say why the permission has no effect. And `removal_note`: a sentence that a page shows before
  the person removes a permission. Approvals passes both on, as it does with every member of a row.
- The phone contract describes `flowInstall.author.agent_id`: the Fonso that asked for an automation, for the
  name and the place of its card only. Approvals passed it on before, too.
- New page `test-vectors/README.md`: how to read the recorded samples, and where a live reply differs from them.
- A worker's request to read, change or run something names the job that the worker was started for
  (`subject.workerTitle`), as cards for commands outside the sandbox already do.
- The short line of a permission card names what it adds when that is only one or two rights to change or send:
  "cedar-bot in example-org/repo-00: Start test runs." instead of "…: send."
- The button on a card that opens a service's sign-in again also works for sign-ins at Google and Slack
  (`consent-sign-in/v2`). They have no `resource`, because the vault knows their address. Until now only a
  service with an address of its own could have one. Samples in `consent-sign-in-v2`.
- Agent Coordination can ask whether a module that you installed, one that isn't CortexKit's own, may work in
  your chats. Every choice that allows it needs "Verify it's you". The Permissions page lists the answer under
  the installed module's id, never as a CortexKit module. Samples in `consent-requester-prefrontal-v1` and
  `permissions-installed-module-v1`.

## 0.76.0 (ck-cingulate), 0.19.47 (cingulate-vectors)

- On Windows, permission requests and cards for a command outside the sandbox reach a person. Approvals
  accepted only paths that start with `/`, so every such filing there was refused. It now also takes
  `C:\Users\zoe\report.txt` and `\\server\share\folder\a.txt`, on every system alike, and shows them as
  filed. Apps get such paths in `paths` and `sandboxEscape`. A card that covers a folder names it there
  too: "C:\Users\zoe\garden and everything in it". Samples in `windows-paths-v1`.
- A phone is told about permission cards, vault access cards and recovery passkey cards, too, and such a card
  is taken back when it is settled. Until now nothing was sent for these three, so the person saw them only
  after opening the app. Cards that already wait are announced once when Approvals starts again.
- Approvals rests when nothing changes. Before, it rewrote the rows of all settled cards older than a day every
  second, and each time woke every open app connection.
- Lists, answers and the work that runs every second no longer take longer with every card and permission
  request that was ever filed. The first start after the update prepares the database once (schema 37). An
  older version then refuses to open it, and its `ck doctor` says to run `ck upgrade`.
- The empty rows of settled cards that nobody acknowledged, and the notices of closed cards, are removed after
  30 days. A notice that was delivered no longer keeps a second copy of the command and paths it names.
- Without Agent Coordination, or while it is down, Approvals tries to reach it once with growing pauses of up to
  a minute, not once per waiting notice. Before, each closed card was tried again every minute for ever, and
  expiry and the check for ended sessions waited meanwhile. One notice that Agent Coordination can't handle no
  longer holds up the others. A notice about a closed card is given up after 24 hours.
- When many agents wait for answers at the same time, the person can still open the list and answer.
  Waiting calls used the same 64 places as every other call, so about 60 of them blocked everything until
  one timed out. They now have 512 places of their own.
- A module, a session or a local program can have at most 500 cards open. One more is refused with the new
  code `elicitation_too_many_open`: try again when some are closed, and use a `dedup_key` for repeats.
- The list of open cards loads only the cards of the page it shows. Before, each page loaded all of them.
- A card that would have more than 2 MiB when it is read is refused with `elicitation_request_too_large`.
  Before, one very large card hid all later ones on every device and stopped the feeds of answers. A card
  of that size from an older version is left out of the list, and the feeds serve its outcome without its
  content (`content_omitted: true`).
- SECURITY.md and the READMEs name every device that may answer a card. The desktop app on a paired
  computer was missing, although it has been able to answer for a while.
- "Verify it's you" on a computer opens for cards whose title or choice has an invisible character that
  Arabic names bring along (U+061C). Before, no window opened and the app said that the check failed. A
  text that is too long for the window now ends in "…".
- If a module changes the entries of a card with lists to pick from but not their digest, the card gets a
  new id. Before, an answer to the old list counted for the new one.
- A passed "Verify it's you" on a computer still counts when the module files the same card again while
  the window is open. Before, the person had to check again although nothing on the card had changed.
- An open card keeps the names of its Fonso and project when it is filed again while the names can't be
  read. Before, ids replaced them.
- The card that explains how to open a folder in macOS stays while a session that asked for it later is
  still running. Before, it disappeared when the first one ended.
- A choice with an effect that Approvals doesn't know counts as one that allows something: the text of a
  temporary preview must have been opened, a password field must be filled, and a card for one remote run
  is refused.
- The card of a local program that runs beside a worker says "an unverified local process", as every card
  of such a program does. Before, it named the worker's Fonso.
- If the approval of a settings change can't be verified and the same change was filed again meanwhile,
  the open card says so and the first one closes. Before, the report failed and the first card stayed
  "Approved".
- On cards for a command outside the sandbox, hidden and direction characters in the reason and in the
  paths show as U+FFFD, so a folder can't look like another one. The module still reads what it filed.
- A notification says who asks by the name on the card, for example "Credential Vault" or "Automations". For
  cards without a Fonso it had an internal id such as "reserved:basal", or "operator decision".
- An answer to a settings card that was recorded in time is confirmed when the app sends it again after the
  deadline. Before, the app was told that the card had expired, although the change was approved.
- On a paired Desktop, "Verify it's you" for "Always allow these programs for this project" names the lasting
  permission. It said "Run one command outside the sandbox?" before. For a permission request it says "Approve
  the request shown in Alfonso" instead of only "Worker permission".
- A card from a quick session in a project says "Quick session in project Garden", and one from a module
  without a Fonso the module's name. It said "reserved:aft in project Garden" before, also in the
  notification.
- A permission request says in which project it was made, for example "Cedar in project Garden", and for a
  command in which folder it runs ("Folder"). A request that names no file says so instead of "0 paths".
- `expectedRound` is ignored on every card that has no rounds, as the contract says. Permission cards and
  vault cards refused an answer with it, also a "Decline".
- When an answer to an automation's install card is refused, for example because "Verify it's you" was
  cancelled, the returned card again has the lines that describe its keys (`rows`).
- An app that can't offer "Always allow these programs for this project" gets the option on a card where
  another device chose it, so it can say what was chosen.
- The card for a recovery passkey file says "Your device makes a passkey file", because a Desktop can make
  it, too, and names the computer. It showed the first eight characters of the computer's id before. Samples
  in `vault-recovery-passkey-served-v1.1` and `desktop-paired-vault-cards-v1` have the new text.
- When the name of a Fonso on a permission request wasn't known at first, an app that polls the list gets it
  as soon as it is. It kept showing the id until something else changed. A local Desktop that starts to
  declare `config-plan` gets waiting settings cards at its next poll. Only `revision` differs in the samples of
  `phone-ordinary-cards-v1`, `served-time-v1`, `config-plan-files-v1` and `config-plan-local-v1`.
- A setting in Approvals' settings file is refused with a text that says what to do: "Approvals has no
  settings. Remove everything from its settings file."
- Doctor no longer says "in use" when Approvals only crashed. It says that Approvals is running or stopped
  without closing its store, and what to do.
- An app may show a list of several pages when only the revision moved between them, and read it again
  later. Starting over each time could take many attempts while agents wait.
- The phone and requester contracts name what was missing: `peer_build_not_production`, the feature for
  dangerous choices with its refusal, and which members a permission card doesn't take.
- "For an hour" counts from the moment a program asks. If nobody answers for an hour, the choice is now
  refused, instead of giving a permission that is already over; the card stays open for the other choices.
  A program can no longer ask for a permission that has already ended.
- An app that lost the reply to an approval and sends it again after the card's end learns that the
  approval was taken. Before, it read that the card had expired.
- An automation's install card says when one of its permissions ends and which other ones it replaces.
- A computer whose name has a joined emoji or another hidden character keeps its name on cards and on the
  Permissions page, without that character. Names of more than 64 characters are shortened.
- The line under a card's title marks characters in a project's folder name that would disguise the path.
- A permission that was removed and then given again is an ordinary permission on the Permissions page.
  While the message bus was down, it said "Revoke pending" and couldn't be removed.
- A removal that a module refuses at first, for example because it's busy, reads as pending. Before, it
  read as refused, although it was kept and removed the permission later.
- Removing a permission of a stopped module that can't be told later no longer asks for "Verify it's you"
  first, only to say that the module can't be reached.
- After a shared permission was removed on one computer, the page still shows the other computers that have
  it, also when nobody had opened the page since Approvals started. In
  `permissions-secret-fleet-served-v1` the sample `non-home-revoke-legacy.json` gains
  `fleet_status_read_at_ms` in `list_after`.
- When a module can't show that a removal on all computers reached the others, the page says that it couldn't
  be confirmed there, and removing the permission again asks the module again. Before, the page waited for
  ever and a second removal did nothing (`revoke.failed` with `no_removal_record`). In
  `permissions-fleet-v1` the three samples `served-list-kept-malformed-confirmation-*` gain that member,
  and with it another `version`.
- Data about shared permissions that Approvals can't read, for example from a newer module, is logged once
  per module instead of once per permission on every read of the page.
- The Permissions page waits at most five seconds for Connected Devices. With many shared permissions it
  waited five seconds for every 64 of them while Connected Devices hung or restarted.
- "On all computers" is no longer offered for a permission that was removed here and then given again,
  because that removal was always refused.
- A removed permission no longer stays on the page for ever because of a computer that isn't paired any more. It
  leaves 30 days after the removal; until then it shows that this computer didn't confirm.
- A removed permission that had a time limit leaves the page when that time is over. Before, it stayed for
  ever if one of its computers never answered again.
- When a module can't read some of its permissions, the page no longer takes a removal as done only because
  the permission is missing from the list; it stays "Revoke pending" until the module confirms it.
- While modules are still starting, the Permissions page waits up to three seconds for them. If some are
  still missing then, an app that declares `permissions-catalog-state` is told (`catalog_incomplete`), so
  that it doesn't show an empty page as "no permissions". Samples in `permissions-catalog-state-v1`.
- A permission for the whole disk says so: "/ and everything in it". The folder's name was missing.
- More samples: `desktop-answers-requester-v1` shows what a module reads after an answer on the computer itself,
  and `flow-install-grants-v2` has two cards in the form that automations really file, approved with one
  signature.
- A permission card stays open, with its id, when the vault files it again and only the names of bots or keys
  differ. Before, a new card took its place. The card shows the new names and keeps earlier ones that are
  missing now.
- After a restore from Backup & Restore, no card id, feed position or list version is given out a second time.
  Before, modules could miss answers, a phone could stay silent about a new card, and an app could continue
  from a change that the restored store never had. New ids are longer (`el_1798080080655`); they were always
  opaque.
- A card that expired while the computer slept for more than a day is now read as `expired` for 24 hours after
  waking up. Before, the module that waited for it got "not found" (`elicitation_not_found`).
- An approved permission for other computers that couldn't be sent before its deadline is no longer tried again
  once a minute for ever. `ck doctor` still tells you about it.
- The same permission can no longer wait on two cards. A module that files it again without a `dedup_key` gets its
  open card back; any other repetition is refused (`elicitation_request_conflict`). Before, the person could
  approve only one of the cards, and the other one failed with a database error.
- Going back to an older version while a newer kind of card is open no longer takes the whole list down or stops
  Approvals from starting (from this version on). The older version leaves out the card it can't read, says so
  once in its log, and still closes it at its deadline.
- When a module extends an open card while Agent Coordination is away, the notice that is sent later has the new
  deadline.
- After the clock is set back, for example on a computer that also runs Windows or Linux, waiting notices,
  approved permissions and removals are sent at once, not hours later, and `consent.await` still ends in time.
- An open permission request no longer causes a call every second for as long as it is open. Approvals asks about
  its session at once and then every 15 seconds.
- The list of open cards no longer waits half a second or more per permission request while Fonsos and Projects
  is down or slow, only half a second for all names together.
- A full disk, a folder that wasn't mounted yet or a database that another program used while Approvals started no
  longer leave it dead until somebody restarts it: it tries again by itself. `ck health cingulate` now says what is
  wrong and what helps, also when the database fails later. Before, it said "ok" then, and the log got one error
  per second.
- `ck doctor` no longer says that a permission removal may be lost while its module is stopped. It waits until the
  module runs again, and if you uninstalled the module, there is nothing to do.
- The help page is new: what Approvals does for you first, where to click in the apps, and the technical part at
  the end. It also says that requests to read or change files and to run commands stay in the database.

## 0.75.0 (ck-cingulate), 0.19.46 (cingulate-vectors)

- One "Verify it's you" for a whole card. A card with several permissions, or an automation's install card
  with several keys and connections, is approved with one signature (`grantListSignature`) instead of one
  for each permission. The signed containers then carry `digests`; reading them needs
  `cortexkit-fleet-records` 0.2.2. Such a card says with `signatureList` whether the vault, the
  guard and Connected Devices on that computer read one signature, so an app knows it before the check.
  Declares `signature-list/v1`. One signature for each permission is still accepted for now. Samples in
  `grant-card-batch-v2` and `flow-install-grants-v2`.
- Permission cards work for repositories of company accounts at GitHub, whose names end in an underscore
  and a short code, for example `anna_acme` (`cingulate-grant` 0.4.1). Samples in
  `grant-repository-owners-v1`.
- The card for allowing a bot one single action (`broker_action`, `broker-action-approval/v1`) is gone. Nothing
  ever filed one. Such a filing is now refused as an unknown kind.
- Newer shared libraries. When the message bus loses a change while a computer's own bus restarts, it is
  noticed within five seconds instead of minutes later.

## 0.74.0 (ck-cingulate), 0.19.45 (cingulate-vectors)

- An approval card can carry a button that opens a service's sign-in again, for example "Cloudflare needs
  more access" with "Add access…" (`sign_in`, 0.74.0). The button is no answer: Approvals checks, keeps and
  serves its data. Only Service Connections may file it, from its own route. Declares `consent-sign-in/v1`;
  samples in `consent-sign-in-v1`.
- While such a card is open, a new text or button updates it under the same id and tells nobody again.
  Other cards with a changed text are still replaced.
- `consent.withdraw` takes `reason: "access_added"` for such a card, and apps read it as
  `withdrawnReason`. On any other card `reason` is refused; before, it was ignored.
- The samples in `vault-statements-v1` show only what the vault really writes: names without spaces, the
  catalog's key as provider, and all three durations for an SSH key. One case that never occurs is gone.

## 0.73.0 (ck-cingulate), 0.19.44 (cingulate-vectors)

- A permission card says in its second line what it's about, for example "cedar-bot in
  example-org/repo-00: read, change and send. For Cedar, on Studio." Before, it said only "Review 1 access
  row(s) on 1 computer(s).", so four cards in a list looked the same.
- Approvals needs CortexKit's core 0.25.19. On a new computer, an older one doesn't recognise Approvals as
  CortexKit's own, and then a paired phone couldn't open its cards.
- The Permissions list says for each shared permission whether it can be removed on all computers
  (`fleet.revoke_all`), so an app doesn't have to offer it and then be refused. Declares
  `permissions-revoke-all/v1`.

## 0.72.0 (ck-cingulate), 0.19.43 (cingulate-vectors)

- The page that shows what a paired phone or app may do has readable names for Approvals' operations.
- On Linux, Approvals shows its own name in `ps` and `top` instead of a number, and its data folder is
  closed to other accounts also when the log is opened first.
- New library `cingulate-statements` 0.1.0 for apps: it reads the vault's statements about secrets,
  local programs, automations and vault access, and builds the envelope that a device signs. Samples
  for other languages are in `vault-statements-v1`.
- Approvals reads the vault's statements with that library. A vault access card may now name an id that
  the vault reserves for a certain program: the vault decides who may read it, and refuses the others
  before there is a card. A statement whose `coverage` the vault doesn't know no longer files.
- An app can ask for the computer's time on every card (`served-time`), so a phone with a wrong clock
  shows the right time left. Declares `served-time/v1`; samples in `served-time-v1`.
- A card can no longer change between one computer and every computer while it is open: a refresh
  that adds or removes `applies_to` files a new card. `every_computer` is its only value.
- One sample set, `phone-ordinary-cards-v1`, shows every answer and refusal for the four kinds of cards
  that a phone answers without a signature.
- The contract says what an app may ignore on a card that is newer than the app, and that an answer
  belongs to the content its card id had on the screen.

## 0.71.0 (ck-cingulate), 0.19.42 (cingulate-vectors)

- Every download starts with Approvals' own license.
- The title and text of a release come from the step that all CortexKit modules share.
- Apps can say that some of a module's permissions couldn't be read, instead of showing the rest as
  if it were everything. The module marks its list with `incomplete: true`; apps that declare
  `incomplete-permissions` get the mark, also on a stopped module's last list. Declares
  `permissions-incomplete/v1`; samples in `permissions-incomplete-v1`.
- When removing one permission takes more with it, the module can add one sentence for the person
  (`message` beside `revoked`), and Approvals passes it on.

## 0.70.0 (ck-cingulate), 0.19.41 (cingulate-vectors)

- Permission cards show the names of Fonsos and of bots or saved keys instead of their ids. The
  guard files the latter as `grant.subject_names`; declares `grant-subject-names/v1`.
- One choice on a card can ask for "Verify it's you" by itself (`options[].require_presence`), so a
  card can offer a lasting permission beside a choice that stays one press. Apps that don't know it
  get the card without that choice. Declares `option-presence/v1`; samples in `option-presence-v1`,
  and for a real Gmail card in `gmail-send-card-served-v2`.
- A settings card can show the settings files of a project or a workspace that it accepts, the safety
  level before and after, and that it replaces settings that couldn't be read. Such a change can now
  be approved instead of only declined. The requester sends `files`, `safety_level` and
  `replaces_unreadable_settings` in `config_plan` to a service that lists `config-plan-files/v1`.
- An app receives these members when it also declares `config-plan-files`. Any other app gets the
  card without them and with their names in `other_sections.not_shown`, so it can only decline.
  Samples in `config-plan-files-v1`.
- On a computer without the message bus, removing a permission takes effect at once or says that the
  module can't be reached; it no longer waits for a bus that isn't installed. While the service is
  still starting modules, such a removal asks to be tried again. Needs a service that sends
  `catalog_complete`; with an older one nothing changes. Declares `grant-revoke-without-bus/v1`.
- Apps can keep showing the permissions of a stopped module, as Approvals last read them, and remove
  them. The module applies such a removal at its next start. Removing a "Don't allow" still asks for
  "Verify it's you", an allow doesn't. Declares `permissions-last-read/v1`; samples in
  `permissions-last-read-v1`.
- A permission card whose delivery window is longer than 7 days is refused at filing instead of
  being unreadable for every app. So is a batch card with a decision other than `keep_existing`.
- Approvals writes its log in the shared CortexKit format to daily files in `logs/` inside its data
  folder, redacts secrets and keeps 14 days, so that a `ck doctor` problem report can include it.
  `ck module logs cingulate` shows it as before. If the folder can't be opened, Approvals still
  starts and logs to stderr.
- Hidden characters in a card's text show as � instead of misleading the person who reads it: ones
  that turn text around, invisible ones, line separators, and control characters except newline and
  tab. The text of a temporary preview, ids and fields that a digest covers stay as filed, and a
  permission request keeps its stored command and paths; only its composed text is cleaned.
- `ck doctor` reads the log with a list of all log texts (`doctor-manifest.json`). CI refuses a text
  that isn't in it.
- Released programs no longer contain folder names of the computer that built them.

## 0.69.0 (ck-cingulate), 0.19.40 (cingulate-vectors)

- Approvals stores its cards with SQLite 3.54.1. The version before had a bug that could, in rare
  cases, corrupt a database while its write-ahead log was reset.
- On a Mac, Approvals flushes the drive's cache when it saves, so a power cut can't undo an answer
  that was reported as saved.
- On Windows, Approvals no longer gives itself access that a person denied on an existing folder, and
  its private files also work under long paths.
- Publishing a fleet setting checks that the hub's bucket is still the one that was read. After a
  rebuilt bucket or a move to another hub, Approvals reads the setting again before it writes. If the
  hub's answer to the write is lost, it checks whether the setting was stored and writes it again if
  it wasn't. With a message bus too old to name its hub, the reply is `hub_unavailable`.
- `release-manifest.json` names the store's format, so `ck upgrade` copies the store before a
  release that changes it and `ck upgrade --undo` can put it back.
- Release notes come from `.cortexkit/release-notes/v<version>.md`.

## 0.68.0 (ck-cingulate), 0.19.39 (cingulate-vectors)

- Approvals logs when a module's permissions listing starts failing, why it failed, and when it recovers.
- Record Gmail send cards, local, with a single recipient and from a paired computer, in
  `gmail-send-card-served-v1`.
- Admit Backup and Restore (`reserved:engram`) for presence-checked generic consent cards, with `card-requester-engram/v1` and handler-generated samples.
- Removals use the direct path without an outbox only when `catalog_complete: true` proves that no
  message bus is installed. An incomplete catalog refuses durable removals retryably; older
  services without the member keep their existing behavior. This takes
  effect once the client library carries the member.
- Approval cards now say “Fonso” for the AI partner and “Fonsos and Projects” for the module.
- A secret-use card raised by a worker names the Fonso that the worker acts for, and shows the
  worker's title when available.
- Add `local-secret-cards-served-v1.3`: AFT's local password and SSH key cards with their "Fonso"
  wording, and a sudo card raised by a worker.

## 0.67.0 (ck-cingulate), 0.19.38 (cingulate-vectors)

- `grant-revoke/v1`: a repeated removal remembers the newest request time. A confirmation that
  does not cover it atomically queues and promptly publishes a replacement revoke, without a gap
  in the row's pending state.
- Cingulate store migration 36 adds nullable `grant_revokes.renewed_at_ms`; existing rows and the
  revoke event's original `requested_at_ms` are unchanged.
- Config-plan samples now record optional top-level `dedupKey` repeat metadata on phone, paired Desktop and trusted local Desktop reads, outside the signed statement.
- When a revoke's target id is absent from a readable provider listing, the
  device-check summary now says that the module `no longer lists` the permission.
  An unreadable listing keeps its existing wording and the check is unchanged.
  The affected Permissions revoke samples are re-recorded.

- Email rules can cover only replies to one address. Approvals validates the new
  `replies` recipient kind, serves it only to readers that declare both email-scope
  features, and removes this scope from contradictory denial rows. New reply-only
  cases are recorded in `permissions-email-scope-v1`.

- macOS Approvals releases are Developer ID signed and notarized by Apple.
- Every Approvals release ZIP includes `THIRD-PARTY-NOTICES.md` beside the binary.
- Linux x64 and arm64 release binaries now support glibc 2.28 and newer.

## 0.66.0 (ck-cingulate), 0.19.37 (cingulate-vectors)

- Approvals passes through a durable holder's valid `save_unconfirmed` message
  when the removal is pending and work already allowed by the rule may still finish.
  See the [served samples](../test-vectors/permissions-save-unconfirmed-v1/README.md).

## 0.65.0 (ck-cingulate), 0.19.36 (cingulate-vectors)

- `grant-revoke/v1`: a `fleet_error` is kept only beside outcome `revoked` or `not_found`, so a stored
  failure always means the guard's own computer no longer has the grant.

- Approvals shows when an all-computers revoke removed a grant on the source computer but
  couldn't confirm removal elsewhere. Recorded in `permissions-fleet-v1.4`.

- Approvals gives durable revokes a random ID suffix so a delayed confirmation cannot clear a
  different revoke after a store restore. No migration runs and holders still treat the ID as opaque.
  Re-recorded in `permissions-deny-revoke-v1.2` and `permissions-fleet-v1.3`.

- Windows x64 and Arm64 releases of `ck-cingulate` run without the Visual C++ Redistributable.

- docs: module page

- `grant-revoke/v1`: the holder start rule covers gated grants with no card to fall back on, such as
  an automation's saved approval. Before the first drain they get a retryable refusal, not a card.

- Re-recorded `flow-install-grants-v1.6` and `permissions-secret-fleet-served-v1.1` from tagged Credential Vault samples that distinguish the federation member from the grant's machine ID.

## 0.64.0 (ck-cingulate), 0.19.35 (cingulate-vectors)

- Approvals accepts Credential Vault's durable revoke confirmations.

## 0.63.0 (ck-cingulate), 0.19.34 (cingulate-vectors)

- Fleet secret-use cards resolve the issuing computer by federation member
  fingerprint, not machine ID. `secretUse.computer` exposes `member_id` and
  supplies `machine_id` only for a matching device. Re-recorded in
  `secret-use-fleet-statements-v1.9` and `secret-use-envelope-v1.3`.

- `secret-use-fleet-statements-v1.8` corrects the six normal fleet SSH samples
  to name the calling Fonso instead of using a null agent.

- The contracts state the trusted local Desktop's order for vault-filed fleet
  secret cards: the Desktop commits to its own vault first, and the choice-only
  answer to Approvals then only closes the card.

- `permissions-entry-row-v1` records existing Permissions-page listings and
  revokes for a vault flow connection entry on local and paired Desktop routes.

## 0.62.0 (ck-cingulate), 0.19.33 (cingulate-vectors)

- Approvals reads fleet flow install statements for opted-in clients. Card
  answers carry no vault envelope and still require signatures for grant rows;
  `flow-install-grants-v1.5` records the fleet cases from the vault's bytes.

- Fleet local-program filings offer only `once`; `secret-use-fleet-statements-v1.7`
  corrects the null-agent SSH samples and records session-duration refusals.

- `ck-cingulate --manifest` prints its module manifest as JSON, including build
  provenance, without connecting to the daemon.

## 0.61.0 (ck-cingulate), 0.19.32 (cingulate-vectors)

- `secret-use-fleet-statements-v1.6` records vault-filed fleet cards without a
  Fonso agent, including local Desktop and paired-phone answers and a mixed-agent refusal.

- Only `reserved:claustrum` may file fleet secret-use cards. Other requesters
  are refused with `elicitation_requester_refused`; forwarded-mode filings are
  unchanged. `secret-use-fleet-statements-v1.5` records the vault as the sender
  and adds paired phone and Desktop answers and non-vault filing refusals.

- `ck-cingulate --version` prints the full build commit, as
  `ck-cingulate <version> (commit <40 hex>)`, so placement tooling can record
  which source a staged binary came from. 0.60.0 printed only its first 12 hex.

## 0.60.0 (ck-cingulate)

- `ck-cingulate --version` now names the commit it was built from, as
  `ck-cingulate <version> (<first 12 hex of the commit>)`, and the module
  manifest declares the full commit as `provenance.build_git_sha`. A build from
  a tree with uncommitted changes names no commit and declares
  `build_git_sha_absence_reason: "declined_dirty"`; a build outside a git
  checkout declares `"no_git_dir"`. In CI, `GITHUB_SHA` names the commit.

## 0.59.0 (ck-cingulate), 0.19.31 (cingulate-vectors)

- Call the step before an approval "Verify it's you" wherever the person sees
  it: a counted `permissions.unblock` summary now says `permission that needs
  "Verify it's you"` (or `permissions that need`), the local Desktop
  sandbox-escape refusal message is now "The command didn't run. Verifying it's
  you didn't complete." (`sandbox-escape-desktop-v1.2`), and the contracts use
  the name. Wire names are unchanged, and renamed sections keep their old
  anchors.

## 0.58.0 (ck-cingulate), 0.19.30 (cingulate-vectors)

- Move Approvals' `doctor/v1` checks to `cortexkit-doctor` and
  `cortexkit-doctor-conformance` 0.6.0. A doctor fix is now confirmed only
  through the OS prompt and is refused `no_presence_prompt` when the computer
  can't show one; Approvals offers no fixes, so its findings and wording are
  unchanged. The README's manifest generator is now `cortexkit-log-manifest`
  0.3.4.

- Correct `flow-install-grants-v1.4`: the mixed vault-derived install filing now
  includes Automations' network and secret capability rows and its title-free
  prompt, while preserving the vault's grant and statement bytes.
- Correct `flow-install-grants-v1.3` to match Automations' real filings: the
  declared vault case includes its network and secret capability rows and its
  title-free prompt, and the mixed case keeps catalog connection fields out of
  `manifest_json` while preserving the vault's grant and statement bytes.
- Note in `permissions-deny-revoke-v1.1` that its two all-computers cases use a
  synthetic shared denial: no provider lists one.
- Add `flow-install-grants-v1.2`: automation install cards whose grant entries
  are the Credential Vault's recorded `secret.request_flow_approval` replies
  (provider tag `secret-fleet-readers-v1`, cases `declared` and
  `mixed-flow-and-connection-batch`), byte for byte, filed in Automations'
  served install shape and recorded on the paired phone, paired desktop and
  local desktop. The mixed case carries the vault's connect statement next to
  its grant entry. Earlier samples are unchanged.
- Vendor the Credential Vault's tagged fleet secret recordings (provider tags
  `permissions-secret-fleet-v1` and `secret-fleet-readers-v1`) into
  `test-vectors/permissions-secret-fleet-served-v1/inputs/` and
  `test-vectors/secret-fleet-readers-v1/`, so their replays always run, and
  commit the Permissions frames Approvals serves for them as
  `permissions-secret-fleet-served-v1`, compared byte for byte on every run.
- Add `secret-use-fleet-statements-v1.4` samples of vault-filed fleet
  `secret_use` cards (v4 and local v2 sudo) answered on this computer's trusted
  Desktop route: choice-only `allow` and `decline` recorded with
  `answeredSurface: "operator_app"` and no envelope, the vault's reads, and the
  refusals for an envelope (`invalid_params`) or a signature
  (`elicitation_invalid_answer`) on that route. Approvals' behaviour is
  unchanged.

## 0.57.0 (ck-cingulate), 0.37.0 (cingulate-decode), 0.19.29 (cingulate-vectors)

- Refuse an `allow` on a fleet `secret_use` card that carries
  `envelope_b64url` but no `signature_b64url` with `elicitation_invalid_answer`;
  the card stays pending. The filing vault grants a fleet statement only after
  verifying the device signature, so such an answer could never take effect.
  Decline, forwarded-mode envelope-only answers, the trusted local Desktop's
  choice and flow-install answers are unchanged. Sample in
  `secret-use-fleet-statements-v1.3`.

## 0.56.0 (ck-cingulate), 0.36.0 (cingulate-decode), 0.19.28 (cingulate-vectors)

- Document shared secret permissions in `permissions-v1.md`: the vault lists
  its fleet secret grants as `fleet:<row_key>` rows, and agent holders carry
  `workers`.
- Let the issuing vault (`reserved:claustrum`) file fleet `secret_use` cards
  itself, with an optional `dedup_key` (its request id) and a subject naming the
  statement's agent and worker; forwarded statements from that route and a
  `dedup_key` from AFT or Cerebellum stay refused. Samples in
  `secret-use-fleet-statements-v1.2`.
- Accept a fleet `ck-secret-use-statement/v4` whose `use` keeps the flat
  `{host, path_prefix, location}` or `{origin}` form of a single-destination
  secret, as the vault writes it, alongside the extended `rules`/`origins`
  forms; v1–v3 keep their shapes. New flat-use samples in
  `secret-use-fleet-statements-v1.2`.
- Limit fleet statement durations to `once` and `session` at filing, and record
  fleet local v2 SSH signing samples (`secret-use-fleet-statements-v1.1`); the
  `secret-use-envelope-v1.1` fixtures offer only those durations.
- Re-record served Apple Mail send-card samples
  (`apple-mail-send-card-served-v1.1`): the filing no longer names the agent in
  the title or prompt, and the resolver display name is Cedar, so the card
  header reads "Cedar asks".

## 0.55.0 (ck-cingulate), 0.35.0 (cingulate-decode), 0.33.0 (cingulate-store), 0.19.27 (cingulate-vectors), 0.4.0 (cingulate-grant)

- Add `secret-use-envelope/v1` signed secret-use answers (exact envelope and
  P-256 DER signature retention plus requester readback) and
  `secret-use-statement-fleet/v1` agent v4/local v2 statements with Connected
  Devices computer names; migration 31 preserves fleet reader privacy, and new
  handler-recorded samples cover both routes.
- Add grant cards that offer local and fleet duration choices, and batch grant
  cards that record one decision and queue all approved containers together.
- Use “Keep these permissions?” for `keep_existing` grant cards unless every
  row names a bot subject; the bot-only title is unchanged.
- Require a signed `agent_api_key` destination on an automation's
  `credential` grant row (`cingulate-grant` 0.4.0) and show it on the card as
  “Sent only to …”. Re-record the samples whose credential rows now carry it:
  `grant-secrets-v1`, `flow-install-grants-v1` and `grant-card-batch-v1`.
  `cingulate-grant` also exports its display-only `short_id`.
- Removing a “Don't allow” rule, a row with an unknown effect, or a row Approvals
  can't read now asks for the device check (`operator.confirm` operation
  `permissions.unblock`, never confirmed silently); removing an allow is
  unchanged. Revoke events sent after the check carry `check: "device"`
  (`deny-revoke-check/v1`, migration 33), guards may confirm `check_required`,
  and `effect: "deny"` is allowed on any holder kind.

## 0.54.0 (ck-cingulate), 0.34.0 (cingulate-decode), 0.32.0 (cingulate-store), 0.19.26 (cingulate-vectors)

- Add `doctor/v1` to Approvals for read-only store diagnostics, including a full
  SQLite check and Unix permissions guidance. Logs still go to the daemon's
  stderr capture, outside the paths doctor can collect today.

## 0.53.0 (ck-cingulate), 0.33.0 (cingulate-decode), 0.31.0 (cingulate-store), 0.19.25 (cingulate-vectors)

- Require a connection id on Gmail permission rule scope so separate Service
  Connections grants for the same sign-in can be distinguished.

- Record served Apple Mail send-card samples for paired phones and Desktops,
  including temporary-preview opening and send-once approval.

## 0.52.0 (ck-cingulate), 0.32.0 (cingulate-decode), 0.30.0 (cingulate-store), 0.19.24 (cingulate-vectors)

- Let the verified local Alfonso Desktop approve or decline this computer's
  settings plans. Discover support through `config-plan-local/v1`; Approvals
  checks the signed statement kind for the route, and Connected Devices still
  verifies the answer.

## 0.51.0 (ck-cingulate), 0.31.0 (cingulate-decode), 0.29.0 (cingulate-store), 0.19.23 (cingulate-vectors)

- Bind each listed permission row's `module` to the provider that listed it, so
  revokes address the correct module.

- Local Alfonso Desktop Run once and Always allow prompt only on sandbox-escape
  cards that require presence. Readers discover the change through
  `sandbox-escape-card-presence/v1`; phone and paired Desktop approvals are unchanged.

- Add `transient-preview-once/v1`: generic consent cards can mark a grant choice
  for one send when the temporary preview covers the whole content. Supporting
  readers see the new markers; preview challenges and presence checks are unchanged.

- Serve validated Gmail and Apple Mail standing rule scope on Permissions rows
  for readers declaring `email-scope`. Older readers keep the same rows and
  revoke behavior without the new metadata.

- Match the vault's local-program target rules in `cingulate-grant` 0.3.0 and
  render the destination computer's name and source as `destination_computer`.
  Agent-held secret rows carry a signed `workers` coverage (head only, or head
  and workers, which must be lasting). Re-record the `grant-secrets-v1` and
  `grant-card-secrets-v1` samples; no store migration is needed.

- Add `awaited-work-media-v1.1` served samples, replacing v1 for the
  waiting-approvals link: the same pending Spending Tracker media card, with
  `media.rule.id` and the Alfonso-scoped `media.allowances[0].id` rewritten to
  `agent-a` alongside `scope.agent_id`. v1 left those ids at `example-agent`,
  so the phone read its card as plain media and the waiting row could not
  join. v1 is unchanged.

- Let automation install cards carry the vault's prepared grant rows
  (capability `flow-install-grants/v1`). A `flow_install.secrets[]` entry may
  carry `grant: {record_b64url, payload_b64url}` instead of `statement_b64url`.
  Approvals checks it as a grant card, plus issuer `claustrum`, decision `use`,
  one row held by the card's `flow_identity` on this computer's Connected
  Devices machine id, and distinct grant ids; it refuses `consent_unavailable`
  when Connected Devices can't name this computer. Card deadlines are clamped
  to the grants' delivery. Only readers declaring `flow-install-grants` see or
  answer these cards; served entries add the rendered `rows`. An approval
  carries one `grantSignatures` entry per grant, and its transaction queues one
  signed container per grant for the fleet records publisher. Requester reads of
  approved cards add `grant_containers`. Store migration 30 adds the
  reader-visibility column and lets one card own several outbox rows. Served
  samples are in `test-vectors/flow-install-grants-v1/`, built from synthetic
  vault records.

## 0.50.0 (ck-cingulate), 0.30.0 (cingulate-decode), 0.28.0 (cingulate-store), 0.19.22 (cingulate-vectors), 0.3.0 (cingulate-grant)

- Add `config-plan-v5` served samples for paired Desktop settings approvals,
  declines, removed-key reopening and the local Desktop's current visibility.

- Add temporary previews on generic `consent` cards (capability
  `transient-preview/v1`). A filing may carry `transient_preview: {label,
  text}` instead of `preview`; Approvals stores only its `preview_digest` and
  keeps the text in memory until the card settles. Operator reads for readers
  that declare `transient-preview` show only `transientPreview: {label,
  bytes}`; the new operator query `consent.preview_open` returns the text and a
  per-device challenge, and an approving answer must echo it as
  `previewChallenge`. Cards pending at startup are withdrawn with
  `withdrawn_reason: preview_unavailable` on requester reads. Store migration
  28 adds the reader-visibility column. Served samples are in
  `test-vectors/transient-preview-v1/`.

- Let the verified local Alfonso Desktop read and answer vault recovery passkey
  cards with `clientFeatures: ["vault-recovery-passkey"]`, and add the
  `vault-recovery-passkey-served-v1.1` real-handler samples; v1 is unchanged.

- Advertise `grant-secrets/v1` for grant cards with automation holders, agent
  secret destinations, and HTTP methods on a flow's method-bound rows. Only
  operators declaring `grant-card-secrets` can see or answer these cards.
  Store migration 29 adds the reader-visibility column.
  Add `grant-secrets-v1` payload vectors and `grant-card-secrets-v1` served samples.

- Advertise `answer-uptime/v1` and return `answered_uptime_ms` on requester
  reads (`consent.get`, `consent.await`, `consent.answers`, `consent.outcomes`,
  and `consent.withdraw` of an already-answered card), measured on the
  computer that stores the answer. Operator replies
  and watches are unchanged. See the `answer-uptime-v1` served samples.

- Add `awaited-work-media-v1` served samples: one pending Spending Tracker
  media card from the vendored `budget-media-v1.6` allowance-exhausted filing,
  as the paired phone lists, gets, and watches it. The elicitation id is
  `el_sample_spending_01` and `scope.agent_id` is `agent-a`, so Agent
  Coordination's `awaited-work-approvals-v1.1` waiting row can join the served
  card. The body names no job module or key, and no other byte of the vendored
  filing is changed.

## 0.49.0 (ck-cingulate), 0.29.0 (cingulate-decode), 0.27.0 (cingulate-store), 0.19.21 (cingulate-vectors)

- Remove the `at_console` request field and the `user_not_at_console` answer
  refusal. A person may answer any card from any of their paired devices;
  a card answerable only at the filing computer was a defect, and no filer
  in the fleet uses the field. A filing that still carries it is refused as
  an unknown member, and `atConsole` no longer appears on served cards.
  The tagged `consent-records-v1` console vectors pin the old behavior and
  are left untouched.

- Replay the vault's `bot-grants-switch-v1` consent requests through signed
  grant-card approval and its inventory rows through `permissions.list_all`.

- Add `bot-grants-served-v1` served samples for the vault's `bot-grants-switch-v1` switch: the proposal and migration grant cards as Cingulate serves them (filing, paired phone and paired desktop list, get and watch, local desktop get, signed approve and requester container, old-reader list/get/answer and watch) and the four vault inventory rows as `permissions.list_all` replies.

- Add `fleet-setting-publish-v1.3` served samples using daemon plan records
  whose `issuer` is `subc`.

- Add `grant-card-v2.3` served lifetime and delivery-deadline samples, and
  correct the issuer on the legacy watch filings inherited from v2.2.

- Add `consent-requester-astrocyte-withdraw-v1` served samples: Spending Tracker
  withdrawing its own rule-ask media card through the real handler (pending
  withdraw with the requester readback and the conflicting late phone answer,
  answer-then-withdraw, double withdraw, and unknown id).

- Add `consent-requester-astrocyte-card-wait-v1` served samples: Spending Tracker
  search card from astrocyte `budget-card-wait-v1` as Cingulate serves it
  (paired phone list, get and watch, paired and local desktop gets, phone get
  and watch after the requester withdraw, and phone get after a phone
  `allow_once` answer).

- Add `answer-any-device-v1` served samples: the `at_console` filing refusal
  and a fresh ordinary `consent` card with `require_presence: true` answered
  from each device (paired phone with verified presence, paired desktop with
  its `operator.confirm`, local desktop with its confirmation, plus the
  requester readback), showing no `atConsole` on any route.

## 0.48.0 (ck-cingulate), 0.28.0 (cingulate-decode), 0.26.0 (cingulate-store), 0.19.20 (cingulate-vectors)

- Flow-install approvals can include vault statements for a saved key or
  connection. Cingulate advertises `flow-install-entry-statements/v1`; only
  operator surfaces with `flow-install-entry-statements` and existing secret
  approval support can see or answer these cards. Watch removals retain the same
  visibility after pruning. Existing cards and answer bindings are unchanged.
- Add `grant-card-v2.2` served samples. The three `grant-card-v2.1` vault cases
  are re-recorded with the record `issuer` equal to the payload `issuer`
  (`claustrum`, or `plexus` for `use-mixed`), as guards require. New cases cover
  answer recovery for a v2 and a v1 card on the paired and local desktop routes:
  an identical approve re-sent returns `alreadyAnswered: true`, a conflicting
  choice returns `conflict`, and a decline carries no signature.
  `grant-payload-v2.1` stays current; v1, v2 and v2.1 are unchanged.

## 0.47.0 (ck-cingulate), 0.27.0 (cingulate-decode), 0.25.0 (cingulate-store), 0.19.19 (cingulate-vectors), 0.2.0 (cingulate-grant, unpublished)

- Accept [grant-payload/v2](contracts/grant-payload-v2.md) for grant cards with
  action groups. Cingulate advertises `grant-payload-v2/v1` and shows these cards
  only to operator surfaces that declare both `grant-card` and `grant-card-groups`.
  Migration 026 retains this visibility in the watch journal after card pruning.
- Pin `grant-payload-v2` and `grant-card-v2` samples, including the vault's
  one-row use and 37-row migration cards. The version 1 samples are unchanged.
- Add `grant-payload-v2.1` and `grant-card-v2.1` samples: the same cases as v2
  with the vault's real GitHub action-group digests from claustrum tag
  `github-vocabulary-v1.2` (commit `8fd89251b15bddfce51f230b4a972afe8988b967`).
  The mixed rows use the real `github.commit.check_runs` action. The v2 folders
  keep their placeholders and are byte-identical.
- Bump `cingulate-grant` to 0.2.0. Encoders can mint action group rows; the fact
  projection now carries group ID and digest pairs separately from action IDs.
- Add `fleet-setting-publish-v1.1` served samples built from the daemon's real
  `config.plan` reply: the published write, its identical retry, and the stale
  refusal when the bucket holds a different predecessor, with the test-only
  approval key. The `fleet-setting-publish-v1` folder is unchanged.
- Add `fleet-setting-publish-v1.2` served samples: the same 16 cases with
  low-S P-256 DER signatures, as the desktop verifier requires. v1.1's
  daemon-plan signatures are high-S and must not be used; the v1.1 folder is
  unchanged.
- Add `consent-requester-astrocyte-media-v1.3` served samples for Spending Tracker
  media and limit spending cards from the newer `budget-media-v1.6` filings:
  only `allowance-exhausted` changed there (now $0.12 and $1.12 left). The
  other four media filings and the two limit filings are the v1.2 bytes, and
  v1, v1.1 and v1.2 are unchanged.

## 0.46.0 (ck-cingulate), 0.24.0 (cingulate-store), 0.19.18 (cingulate-vectors)

- Offer only one-time approval or denial on tool-permission and sandbox-escape
  cards from quick sessions. Trying to choose a lasting answer leaves the card
  pending. Add `session-cards-v1` served samples for desktop and paired phone.
- Declare the `shield-check` Lucide icon in the module manifest so Alfonso
  Desktop's Settings page shows one for Approvals (Cingulate).
- Add `consent-requester-astrocyte-media-v1.2` served samples for Spending Tracker
  media and limit spending cards: media cards ask for the computer's presence
  check only when a limit or allowance is passed, so `allowance-exhausted`,
  `ordinary-limit-only` and the new `scoped-limit` join the two limit cards in
  requiring presence. The filings are the `budget-media-v1.4` and
  `budget-owner-v1.4` bytes; v1 and v1.1 are unchanged.

## 0.45.1 (ck-cingulate), 0.23.1 (cingulate-store), 0.19.17 (cingulate-vectors)

- Test shared permission lists against Connected Devices' fleet record status
  v1.1 samples, including local answers and revocations; serve samples for a
  local answer and its higher-revision replacement.
- Show completed shared permission removals for 24 hours, or until a replacement
  appears. Migration 025 saves completion and each computer's signed result.
- Mark this computer in shared permission lists using the daemon's machine id.
- Add `consent-requester-astrocyte-media-v1` served samples for Spending Tracker
  media and limit spending cards as Cingulate serves them, with the typed
  `scope.spend_kind` and `scope.media` passing through every served reply
  unchanged. Existing corpora are unchanged.
- Add `consent-requester-astrocyte-media-v1.1` with the paired-phone route
  (`reserved:callosum`, `fed-phone:<device>`, federated peer class `phone`
  with the production build mark) for all six cards: phone list, get, watch
  and answer from separate stores where the phone settles first, plus the
  paired-desktop answer with the shipped `option-group` member (which changes
  nothing on these cards). The v1 folder is byte-identical.

## 0.45.0 (ck-cingulate), 0.26.0 (cingulate-decode), 0.23.0 (cingulate-store), 0.19.16 (cingulate-vectors)

- List shared permissions with each computer's Connected Devices status. The
  Permissions page can revoke a set on this computer or across computers when
  the guard supports it. Migration 024 keeps removed rows visible while other
  computers may still hold the grant.
- Ask the operator once before revoking a permission. The trusted desktop and
  paired phone confirm silently; other direct callers get a Touch ID or
  password prompt. Without confirmation, no revoke is sent or queued.
- Advertise `grant-card/v1` for grant cards filed by the Credential Vault, Service Connections,
  and Browser and Computer Use. Supporting operator surfaces can read, decline and approve them.
- Store migration 022 records grant-card visibility and creates the signed-container outbox.
  An approval settles the card and writes its signed container to the outbox in one transaction.
  Requesters can read the container immediately. Migration 023 preserves those rows and
  records publish times, retry deadlines, and conflicts. The outbox now sends approved
  containers to the fleet hub without replacing an existing different value.
- Advertise [`fleet-setting-publish/v1`](contracts/fleet-setting-publish-v1.md) for trusted or
  paired operator surfaces to publish signed settings by compare-and-set. Settings are never queued.
- Add `cingulate-grant` for minting and validating [canonical grant payloads](contracts/grant-payload-v1.md) and rendering deterministic grant cards, with conformance vectors for other apps.
- Harden `cingulate-grant` canonicalization: enable `serde_json` `float_roundtrip` explicitly, share the decoder's `canonicalize` helper, and pin the six RFC 8785 reference pairs as byte-exact fixtures.
- consent-card-text-v1: the warning under "Always allow these programs for this project" now reads "The agent can make these programs run any code, through their options or the project's build files, with your full access." Card bodies and samples are unchanged.
- Add `consent-requester-astrocyte-v1` served samples for Spending Tracker approval cards as Cingulate serves them.

## 0.44.0 (ck-cingulate), 0.25.0 (cingulate-decode), 0.22.0 (cingulate-store), 0.19.15 (cingulate-vectors)

- A worker's sandbox-escape card names the worker by its title from Agent Coordination.
- permissions/v1 documents the `project` holder kind, with samples. Cingulate behaviour is unchanged.
- Cards name each requester by its plain product name (for example "Automations", not "Basal").
- Broker action cards name the action and the repository in the prompt and target.
- Tool permission, macOS folder and sandbox-escape cards use plain fact words.

## 0.43.0 (ck-cingulate), 0.24.0 (cingulate-decode), 0.21.0 (cingulate-store), 0.19.14 (cingulate-vectors)

- Queue revokes durably for providers that advertise
  [`grant-revoke/v1`](contracts/grant-revoke-v1.md), even when the provider is
  offline. The permissions inventory marks a listed grant as pending until its
  provider confirms the revoke. Other providers still use direct revocation only.
- Store migration 021 adds the revoke outbox. Pending revokes are republished
  daily with the same id; confirmations are retained for 30 days.
- Advertise `sandbox-escape-always/v1` in `catalog.list`. AFT can file a fixed
  set of programs for a project on a sandbox-escape card. Supporting operator
  surfaces offer “Always allow these programs for this project” with the same
  approval rules as “Run once”; “Don't run” remains the default.
- Record the answer and, when offered, the choice to include the project's
  other worktrees. AFT owns the saved grant. No store migration runs.
- Add `desktop-paired-vault-cards-v1` served samples for feature-gated cards,
  confirmed and declined presence checks, and simulator answer refusals.

## 0.42.0 (ck-cingulate)

- Admit `reserved:colliculus` (Voice and Media) and `reserved:astrocyte`
  (Spending Tracker) for generic `consent` cards only, with the same
  request/await/get/withdraw ownership as the other generic-consent requesters.
  Colliculus names the daemon-stamped carried agent, like the other requesters
  that carry one; Astrocyte carries no subject agent and names the spender in
  its card text. Any other kind refuses `elicitation_requester_refused`.
- Advertise `card-requester-colliculus/v1` and `card-requester-astrocyte/v1` in
  `catalog.list`. File as the matching principal only when the serving Cingulate
  provides that capability. No store migration runs; existing corpora are
  unchanged.

## 0.41.0 (ck-cingulate), 0.23.0 (cingulate-decode), 0.20.0 (cingulate-store), 0.19.13 (cingulate-vectors)

- Advertise `card-applies-to/v1` in `catalog.list`. File optional `applies_to`
  only when the serving Cingulate provides that capability. Phone and desktop
  name the filing computer unless `appliesTo` is `every_computer`; neither
  infers it from `scope`. Requester records use `applies_to`. Readers treat
  unknown tokens as absent.
- The field changes no default, settlement, expiry or presence rule. No store
  migration runs. `consent-card-applies-to-v1` adds a served sample; existing
  corpora are unchanged.

## 0.40.0 (ck-cingulate), 0.22.0 (cingulate-decode), 0.19.0 (cingulate-store), 0.19.12 (cingulate-vectors)

- Advertise `card-no-answer/v1` in `catalog.list`. File optional `no_answer`
  only when the serving Cingulate provides that capability. Phone and desktop
  use `noAnswer` in place of the usual “If you don't answer” default line when
  supplied; requester records use `no_answer`.
- The text changes neither the default option nor settlement or expiry. No store
  migration runs. `consent-card-no-answer-v1` adds a served sample; existing
  corpora are unchanged.

## 0.39.0 (ck-cingulate), 0.21.0 (cingulate-decode), 0.18.0 (cingulate-store), 0.19.11 (cingulate-vectors)

- Let requesters supply an optional `item_noun` on each pick section so phone
  and desktop can name what still needs a choice. Requesters read `item_noun`;
  operators read `itemNoun`. Apps fall back to the section label when absent.
  File the new field only after upgrading Cingulate; older versions refuse it.
- The noun does not affect picks digests or answers. No store migration runs.
  `consent-card-picks-v2` records the new field; v1 is unchanged.

## 0.38.0 (ck-cingulate)

- Let paired Alfonso Desktop clients read and answer statement cards when they
  declare the same approval features as the phone. The vault and Connected
  Devices still verify signatures; paired desktops do not need a production
  build stamp.
- Confirm presence on the answering paired desktop for presence-required cards
  and every sandbox `run_once`. A declined, unavailable, or timed-out check
  does not settle the card. Phone approval and presence reporting are unchanged.

## 0.37.0 (ck-cingulate)

- Let paired Alfonso Desktop clients list, watch, fetch, and answer ordinary
  Approvals cards on the paired computer. The Connected Devices declaration
  admits `app` to those four consent operations and to permissions inventory
  and revocation; remote presence reporting remains phone-only.
- Record the paired desktop's fingerprint on accepted answers. Statement cards
  and approvals that require verified presence keep their existing route
  checks. A paired desktop can decline a sandbox-escape card but cannot approve
  a run outside the sandbox. No store migration or card wire-shape change.
  The device-class harness samples add `fed-app:`.

## 0.36.0 (ck-cingulate), 0.20.0 (cingulate-decode), 0.17.0 (cingulate-store), 0.19.10 (cingulate-vectors)

- Advertise `vault-recovery-passkey/v1`. Production phones declaring
  `vault-recovery-passkey` can read and settle `vault_recovery_passkey` cards;
  the card carries the vault's closed canonical statement and defaults to
  Decline at its ten-minute deadline. Deploy these readers before the vault
  files the cards.
- Store migration 020 preserves the phone-only visibility rule for watch
  removals after pruning. Add synthetic statements in
  `vault-recovery-passkey-synthetic-v1`; existing corpora are unchanged.

## 0.35.0 (ck-cingulate), 0.19.0 (cingulate-decode), 0.16.0 (cingulate-store), 0.19.9 (cingulate-vectors)

- Advertise `card-presence/v1`: any requester card can require the person's check
  on approval. Declines and permission escalation need no check. Card picks
  remain exclusive to generic consent.

## 0.34.0 (ck-cingulate)

- Advertise `consent-card-picks/v1` for generic consent. Requesters can add picker
  sections and require the person's check before approval. Phone and desktop
  clients echo the current digest with the selected ids. An approval that needs
  the person's check requires a production phone's verified mark or the daemon's
  confirmation on the trusted Alfonso desktop route. Decline needs neither.

## 0.19.8 (cingulate-vectors)

- Add `consent-card-picks-v1` with request and answer validation, phone and
  desktop reads, the person's check, and settled requester records. Existing
  corpora are unchanged.

## 0.18.0 (cingulate-decode)

- Validate optional picker sections, their requester-supplied digest, and the
  presence requirement on generic consent cards.

## 0.15.0 (cingulate-store)

- Keep picker fields with the card, replace them on an in-place refresh, and
  record selections and verified presence only on an accepted approval. No SQL
  migration runs: the new JSON fields default to absent on existing records.

## 0.33.0 (ck-cingulate)

- Declare Cingulate's seven phone operations to Connected Devices in the HELLO
  manifest and explicitly state that Approvals hosts no third-party code.
  Declaration-driven phone grants require Core 0.24.57 or newer. The minimum
  Core version for installation remains 0.21.16.
- Pin subc-protocol 0.39.4, subc-client-rs 0.47.3 and the compatible
  cortexkit-bus-client 0.5.1. No store migration or change to card requests,
  responses or authorization is needed.

## 0.19.7 (cingulate-vectors)

- Use subc-protocol 0.39.4 and subc-client-rs 0.47.3 in the vector harness.
  Generated samples and checksums are unchanged.

## 0.32.0 (ck-cingulate)

- Let the daemon-trusted Alfonso desktop see and answer secret-use,
  secret-bearing flow-install, and manifest-binding cards. The desktop asks
  the vault to approve an Allow first; Cingulate records only the choice.
  Notices still say the phone is needed because the vault may not accept
  desktop approval.

## 0.19.6 (cingulate-vectors)

- Add `desktop-vault-cards-v1` with trusted desktop choices and examples of
  answers and callers that are still refused.

## 0.17.0 (cingulate-decode)

- Identify the vault card kinds that can also be answered by the trusted
  desktop without changing which kinds are marked phone-only in notices.

## 0.14.3 (cingulate-store)

- Record the trusted desktop's choice on vault cards without storing a phone
  approval envelope. Phone answers and notice flags are unchanged.

## 0.31.0 (ck-cingulate)

- Remove the development local-operator build option. Only the phone and the
  daemon-trusted Alfonso desktop app can list, watch or answer cards as the
  operator. Plain local programs can still file and read their own cards.
- Plain local programs, including an unstamped `cktui` route, can no longer
  report presence. The phone and daemon-trusted desktop still can.

## 0.19.5 (cingulate-vectors)

- Pin the list, watch and answer refusals for an unstamped desktop route in
  `desktop-trust-required-v1`. Add `presence-v2`, which shows the refusal of an
  unstamped `cktui` report and leaves the original presence samples unchanged.

## 0.16.0 (cingulate-decode)

- Remove the development local-operator build option. Secret approvals are
  always phone-only.

## 0.14.2 (cingulate-store)

- Remove the development local-operator build option. Notices for secret
  approvals always say they need the phone.

## 0.30.0 (ck-cingulate)

- Require the computer's own confirmation before accepting `run_once` on a
  sandbox-escape card from the verified Alfonso desktop app. The system prompt
  uses a fixed summary, never the command text. A failed check leaves the card
  pending. Desktop declines do not prompt, and existing phone and development
  paths are unchanged.

## 0.29.1 (ck-cingulate)

- Keep request dispatch state on the heap to prevent stack overflows on Windows debug builds.

## 0.29.0 (ck-cingulate)

- Serve `vault_access` cards for Claustrum plugin enrollment and credential
  access. The verified Alfonso desktop and production phones with the new
  renderer can settle cards. Only Claustrum's `access.approve` can change vault
  access; Cingulate records the choice and defaults to Decline.

## 0.19.4 (cingulate-vectors)

- Pin Claustrum's `vault-access-approval-vectors-v1` at `61fe45d6` and replay its
  filing and settlement calls. Add `vault-access-cards-served-v1` for the apps, including
  served grant and enrollment cards, both choices and route refusals.

## 0.28.6 (ck-cingulate)

- Declare the module's plain name as **Approvals** (the approved module name
  list), in the manifest and as the settings title.

## 0.19.3 (cingulate-vectors)

- Add `basal-flow-install-cards-served-v1.2` from the flow runner's v1.6 filing
  samples: no card carries the `Dry run tokens` fact, the operator's own
  install names its author `You`, and `package-register` is titled
  `New template`. The earlier served samples are unchanged.

## 0.28.5 (ck-cingulate)

- Refuse new secret-use and flow-install filings whose signed scopes the approving
  apps cannot read, and name the invalid statement and rule. Existing cards and
  signed statement bytes are unchanged.
- The served Basal v1.1 samples supersede v1, whose `flow-secrets` filing used
  a single non-wildcard v3 rule. The historical v1 corpus remains pinned.

## 0.19.2 (cingulate-vectors)

- Regenerate served v1.1 from filing samples v1.5, showing agent authors by name.

- Add `basal-flow-install-cards-served-v1.1` with two local v1 secret
  approval statements from the same vault. The original served samples are unchanged.

## 0.19.1 (cingulate-vectors)

- Add `basal-flow-install-cards-served-v1` with phone and desktop approval
  samples captured from the flow runner module's filed cards.

## 0.28.4 (ck-cingulate)

- Admit Basal to file flow-install and package approval cards without
  Prefrontal. Prefrontal remains admitted. Both attribute cards to the agent ID
  stamped by the daemon on the filing route, and secret-bearing installs keep
  the same approving-device rules. Basal's flow decisions and the wire format
  are unchanged.

## 0.28.3 (ck-cingulate)

- Only a phone running a verified official app can choose **Run once** on a
  sandbox escape card. A refused answer leaves the card open. Declines and
  local desktop approvals work as before.
- Requires Core 0.21.16 or later so the daemon can pass phone build verification
  to Cingulate.

## 0.28.2 (ck-cingulate)

- List Cingulate as **Approval cards** in Settings and declare an empty settings
  schema to the daemon. There are no settings to edit and no settings file to
  create. The consent database needs no migration, approval-card consumers need
  no changes, and the published wire examples are unchanged.

## 0.28.1 (ck-cingulate), 0.14.1 (cingulate-store)

- Include `via_worker: true` in escalated person notices when a worker asked for
  the card, so the approving device can identify worker requests.

## 0.28.0 (ck-cingulate), 0.15.0 (cingulate-decode), 0.14.0 (cingulate-store), 0.19.0 (cingulate-vectors)

- Add `sandbox-escape-approval/v1`: a scoped requester can ask the person to
  run one exact command outside its sandbox. Readers opt in to the full command
  display; only an approving device can answer. Decline is the default and the
  card expires within ten minutes.
- Migration 018 preserves call-key idempotency across restarts and keeps the
  renderer visibility flag in watch changes even after payload pruning. The
  `sandbox-escape-v1` corpus captures served cards, outcomes and refusals.

## 0.27.0 (ck-cingulate), 0.14.0 (cingulate-decode), 0.13.0 (cingulate-store), 0.18.0 (cingulate-vectors)

- Advertise `broker-action-approval/v1` and accept `broker_action` cards from
  scoped requesters. Approving readers opt in with `broker-action-approval`;
  deploy them before enabling filers. Allow binds the exact statement and
  device, while a missed card remains readable for 24 hours as `expired`, not
  a decline. The vault, not Cingulate, verifies approval signatures.
- Migration 017 adds exact-statement deduplication and retains the kind's
  visibility flag in the watch log after payload pruning. The new
  `broker-action-v1` corpus captures the shipped handler contract.

## 0.26.4 (ck-cingulate)

- Use cortexkit-bus-client 0.1.10: replaced connections stop retrying with
  revoked credentials, reissued credentials trigger prompt reconnection, and
  JetStream push deliveries with mismatched subjects are dropped.

## 0.26.3 (ck-cingulate), 0.12.1 (cingulate-store), 0.17.1 (cingulate-vectors)

- Label tool permissions as worker requests only for delegated sessions, and
  name the asking agent instead of the tool provider in the approval headline.
  No store migration or wire-reader changes are needed. The
  `tool-permission-v1.1` served samples include the new wording; the published
  `tool-permission-v1` samples are unchanged.

## 0.26.2 (ck-cingulate)

- Decode subc-protocol 0.37.4, so a federated route whose stamp carries the newer
  members (`origin_principal`, `peer_box_id`, `run_id`, a flow's `agent_id`, the `app`
  peer class) binds instead of being refused as an unknown field.
- Add the test-only `desktop-dev-cards-v1` corpus of local-operator served
  cards, answers and refusals for the desktop app. Correct the phone contract's
  description of the development-build exception; release authority is unchanged.

## 0.26.1 (ck-cingulate)

- In development builds, the desktop app now receives pending-card updates when
  the phone answers secret approvals that the desktop app can list.

## 0.26.0 (ck-cingulate), 0.12.0 (cingulate-store), 0.17.0 (cingulate-vectors)

- Rename the active orchestrator module to `prefrontal`. Share exact alias checks
  for `reserved:prefrontal` and `reserved:prefrontal-core` across requester admission,
  scope ownership, permission relays, stored escalation provenance, withdrawal,
  presence readers and the outcomes feed. Stored identities are not rewritten;
  neither alias admits a foreign scope or grants operator authority.
- Send scope descriptions and session notices to `prefrontal`. The fleet cutover
  stops prefrontal, restarts the bus with renamed durable subscriptions (the
  server's saved reader cursors), places this release, then starts the renamed module.
- Migration 016 rebuilds the card-settled outbox, remaps all pending old-reader
  pointers to `prefrontal`, and moves publication/drop counters in the same
  migration transaction. Acknowledged pointers were already deleted, so their
  historical message ids are not rewritten or republished. The reader CHECK keeps
  the old spelling so a rollback can still enqueue old-name pointers.
- Publish outcomes wake-ups on `event.cingulate.card_settled.v1.prefrontal` with
  message ids `<id>:prefrontal:<seq>`. Add the `card-settled-v1.1` sample tag and
  retain every file in the published `card-settled-v1` tag unchanged.

## 0.25.4 (ck-cingulate), 0.13.4 (cingulate-decode), 0.11.2 (cingulate-store), 0.16.5 (cingulate-vectors)

- Mark escalated notices with `phone_only: true` when only the phone can answer,
  and explicit `false` otherwise, so prefrontal can treat the marker as
  authoritative. Absence identifies older Cingulate versions needing a kind-based
  fallback. Share the phone requirement with card visibility and backfilled
  notices; keep existing feature checks and non-escalated notice bytes unchanged.
- Regenerate the current config-plan and sealed-text notice samples and their
  checksums; keep the historical corpora unchanged.
- In `dev-local-operator` builds, allow secret-use, manifest-binding and
  secret-carrying flow-install approvals on the stamped local-operator route
  with the phone's feature flags and envelope shape. Bind these unsigned
  development envelopes to the all-zero device fingerprint, refuse signature
  members, and set `phone_only: false` for these kinds. Config plans remain phone-only;
  release-build authority and ordinary-answer provenance are unchanged.

## 0.25.3 (ck-cingulate), 0.13.3 (cingulate-decode), 0.16.4 (cingulate-vectors)

- Accept optional structured warnings, comparisons and capabilities on package
  and flow-install consent cards. Validate closed shapes, byte bounds and
  comparison change rules while permitting future change tokens as plain rows.
  Refuse these members on other kinds before specialized normalization.
- Preserve the structured members through durable storage, deduplication and
  requester, phone and desktop card projections, with no storage migration.
  Readers without support continue to show the producer's `changes` text.
- Add the checksum-pinned `flow-card-structure-v1` corpus, based on the real
  module-self-diagnosis version 3 package, with update and new-install requests
  and byte-for-byte requester, phone, watch and desktop served records.

## 0.16.3 (cingulate-vectors)

- Add the test-only `local-secret-cards-served-v1.2` corpus from AFT's local
  secret request cards v1.2 and the vault's local-use samples v1.2. Pin all seven
  inputs and all served bytes, and regenerate the complete corpus through the
  consent handlers. Only SSH card files differ from v1.1; sudo and Git files
  remain byte-identical. No runtime, wire-reader or store migration change.
- Add the test-only `local-secret-cards-served-v1.1` corpus from AFT's rebuilt
  requests, with vault cards filed under their statement-matching head stamps.
  Pin and regenerate both corpora independently; the served v1 corpus and its
  manifest pin remain unchanged. No runtime, wire-reader or store migration change.

## 0.25.2 (ck-cingulate), 0.13.2 (cingulate-decode), 0.16.2 (cingulate-vectors)

- Accept the vault's local-use samples v1.2: SSH statements must omit `purpose`,
  while sudo statements still require a non-empty `purpose`. The statement
  version remains `ck-secret-local-use-statement/v1`.
- Pin the v1.2 sample bytes and exercise their local and forwarded approvals.
  Retain the v1 and v1.1 corpora and their named tests; previously accepted v1.1
  SSH statements with `purpose` are now explicit refusal cases.
- Keep both historical served-card corpora byte-pinned. Their SSH vault cards
  now have named refusal tests; all other cards still regenerate byte-for-byte.

## 0.16.1 (cingulate-vectors)

- Add byte-pinned local-secret request cards and their served list, get and watch records.

## 0.25.1 (ck-cingulate), 0.13.1 (cingulate-decode), 0.11.1 (cingulate-store)

- Retry settlement pointers separately for each reader. A reader that rejects
  or times out on a pointer no longer holds up other readers, even with a large
  backlog. Pointers stay in order for each reader; a lost bus connection still
  reconnects with backoff.
- Require JSON strings for local-use programs, uses and undoability values.
  Object forms such as `{"sudo":null}` are refused rather than treated as the
  string `"sudo"`.
- Keep reader activity out of public health responses. Bus health now reports
  only the connection state and total pending, published and dropped counts.
  Reader-specific counts are logged when publishing starts failing or recovers.

## 0.25.0 (ck-cingulate)

- Accept the vault's local-use statements (`ck-secret-local-use-statement/v1`)
  on `secret_use` cards, for releasing a sudo password once and for SSH signing.
  Only the AFT module may file them. Each statement has a closed shape: sudo
  carries a `local_program` secret, a sudo target, `expects` and `undoable`, and
  offers only `once`; SSH signing carries the enrolled key and an SSH target and
  offers `once`, `hour` or `session`. A card never mixes local-use and other
  statements. `agent_id` is always present and may be null; a worker scope
  accepts null or its `on_behalf_of_agent`. Pin the vault's v1 and corrected
  v1.1 sample packs unchanged.

## 0.24.0 (ck-cingulate)

- Publish a `card_settled.v1` bus pointer when a card settles: one message per
  reader per settlement (`{elicitation_id, feed, seq}`, message id
  `{elicitation_id}:{reader}:{seq}`), to the filing module on the answers feed
  and to prefrontal-core on the outcomes feed. Pointers are queued in the same
  store transaction as the settlement (schema 15 outbox) and retried until the
  server acknowledges them; readers reread through `consent.answers` and
  `consent.outcomes`, which stay the source of truth. At most 16,384 pending
  pointers per reader; overflow drops that reader's oldest, which a newer pointer
  covers. The publisher wakes on store writes, with a 30-second backstop. Health
  reports bus connection and per-reader pending, published and dropped counts.
  Production-generated `card-settled-v1` samples.
- `permissions/v1`: state that `scope` is opaque to readers. A reader keeps a row
  whose `scope` token it doesn't know, shows its `scope_label` and offers revoke.
  Add the checksum-pinned `provider-list-unknown-scope` sample with the vault's
  `local_sudo` and `local_ssh_sign` tokens. Contract and test data only; no
  runtime behaviour change.
- Add the optional `permissions/v1` row member `ends_with_holder` and the
  checksum-pinned `provider-list-ends-with-holder` sample for holder-bound grants
  with and without an expiry. Contract and test data only; no runtime behaviour
  change.

## 0.23.1 (ck-cingulate)

- Add `sealed-text-v1.1` vectors sealed with the card-bound HPKE info and
  document the test-only recipient key; the pinned v1 vectors are unchanged.
- Refuse unauthorized permission answers before parsing or store access. Audit
  malformed answers with fixed reason codes and byte lengths, never raw params;
  retain at most 32 attempts per ask with a dropped count, preserving accepted
  escalation identity. Migration 14 also atomically scrubs and bounds historical
  audit rows; malformed stored records fail the migration rather than passing
  raw bytes through. Ordinary and config-plan answer paths do not audit raw params.
- Require daemon-stamped agent scopes for AFT ordinary consent, attribute head
  and worker filings to their stamped agent and refuse retired agents. Keep
  permission and secret-use admission unchanged. Add scoped `sealed-text-v1.2`
  served vectors; leave v1 and v1.1 byte-for-byte unchanged.
- Include config-plan support in conditional pending-list revisions. Retain
  config-plan watch visibility through pruning so unsupported watchers never
  receive its card or removal id. **Take a store backup before deploying:** schema
  14 (`014_config_plan_visibility.sql`) backfills visibility and clears old
  unclassified watch history. Older cursors receive a reread, not a replay;
  sequence numbers and card/answer rows are preserved.
  Add `config-plan-v4` served samples for the revision suffix and fixed refusal
  text; v3 remains frozen with explicit success/revision and refusal-code checks.
- Skip diagnostic JSON parsing over the 1,310,720-byte frame limit; bound and
  sanitize logged method/kind/id tokens and replace content-echoing serde refusal
  messages with fixed field messages.
- Enforce option ids at 1–64 characters and labels at 1–200, without controls;
  align the requester contract.
- Correct security and README claims: session notices carry private content,
  timeouts can leave cards pending and sealed-input release is logical deletion,
  not secure erasure of WAL, backup or snapshot copies.
- Pin third-party workflow actions to full commit SHAs, retaining the shared
  org-owned design gate on master. Validate manual release tags and the core floor.
- Declare and CI-check `requires_core = "0.21.6"`, matching the release-manifest
  reader and requiring the first core line with operator-app/v1 and registration
  channels (daemon 0.45.3). Public installs must wait for a public compatible core;
  the latest public core at release preparation is 0.21.3. Setup refuses older cores.

## 0.23.0 (ck-cingulate)

- Add ordinary-consent `sealed_text` inputs, carrying a one-time HPKE public key
  and shape-checked encrypted answers. Admit AFT as an ordinary-consent filer;
  `secret_use`, `manifest_binding`, `config_plan`, flow-install/package and
  tool-permission cards cannot carry these inputs.
- Keep encrypted payloads only in answer rows. Only filer get/await reads them;
  other projections show `input_supplied`. Add owner-only idempotent
  `consent.release_inputs`, withdrawal/expiry cleanup, and a restart-safe
  ten-minute settlement sweep. Retain only an answer fingerprint for retries.
- Store migration 13 (`013_sealed_text.sql`) adds nullable `sealed_inputs_json`
  and `sealed_answer_sha256` columns to `elicitation_answers`. Take a store
  backup before deploying 0.23.0, which applies migration 13 when opening the
  store; existing answer payloads and cursors are preserved.
- Document phone/desktop and requester shapes and add real-HPKE,
  handler-generated `sealed-text-v1` samples. HPKE is generator-only, never a
  Cingulate runtime dependency.

## 0.22.0 (ck-cingulate), 0.10.0 (cingulate-store), 0.14.0 (cingulate-vectors)

- Accept ordinary card answers through the daemon's verified `operator_app`
  desktop bind stamp. Preserve phone-only rules and refusal codes for secret-use,
  manifest-binding, config-plan, and secret-bearing flow-install cards.
- Replace the always-on development local-operator constant with the default-off
  `dev-local-operator` Cargo feature. Version output and health detail report its
  state; public release artifacts must omit it. Environment settings cannot enable it.
- Persist optional `answered_surface: "operator_app"` in ordinary outcomes and
  `via: "operator_app"` in permission audit attempts, without changing device
  fingerprints or user/head authorization. Add served desktop provenance samples.

## 0.21.1 (ck-cingulate)

- Upgrade to subc-client-rs 0.40.3 and subc-protocol 0.37.1 so supervised
  launches can register over the daemon's child-bound registration channel.
  Consent operations, refusals and store paths are unchanged.

## 0.9.1 (cingulate-store)

- Give config-plan and person-notice tests distinct scratch stores even when
  parallel threads read the same clock value. Reserve each root exclusively and
  cover opening both databases together, cleanup and reopening with a repeated-clock test.
  Test-only change; production storage is unchanged.

## 0.21.0 (ck-cingulate), 0.12.0 (cingulate-decode), 0.13.0 (cingulate-vectors)

- Type the true-only launch-manifest `program_changed_since_target` and
  `program_changed_since_active` flags. Origin is optional and programs may be
  empty, but each entry needs a program or flag.
- Add bounded, rollback-only `apply.rollback_programs` detail and the closed
  `route_rebind` module transition. Preserve stored 0.20 cards unchanged.
- Publish handler-generated `config-plan-v3` samples without changing v1 or v2.
  Callosum files these typed members only after the phone reader is live;
  until then it keeps filing them as other sections (Decline-only).

## 0.20.0 (ck-cingulate), 0.11.0 (cingulate-decode), 0.9.0 (cingulate-store), 0.12.0 (cingulate-vectors)

- Add closed, bounded `config_plan` apply/restart scope, affected projects,
  policy changes and launch manifests. Allow zero field changes when a policy
  or program row records the change; keep unknown sections Decline-only.
- Add the `layer_file` policy change for settings-file edits with no effective
  setting change, carrying only absent/file-hash facts.
- Bind config-plan answers to `expectedRound` (omitted means 0) inside the
  recording transaction. Return typed `round_changed` results for stale rounds
  and `statement_reused` for previously recorded statement digests, while
  preserving exact current-round retries. Reuse the existing audit digest
  column; no migration is needed.
- The phone must read and render every new member in the checksum-pinned
  `config-plan-v2` samples before Callosum files them. Preserve the original
  `config-plan-v1` payload unchanged.
- Persist all sections in the existing record JSON and project them unchanged
  across phone/requester reads and reopened rounds. No schema migration is
  needed. Historical cards without an apply summary remain readable and
  Decline-only.

## 0.19.0 (ck-cingulate), 0.10.0 (cingulate-decode), 0.8.0 (cingulate-store), 0.11.0 (cingulate-vectors)

- Add `consent-config-plan/v1`: Callosum-only, fail-closed settings approval
  cards with typed changes and private requester bindings. Subjects and pushes
  describe this computer, never an agent or session.
- Carry bounded phone statement/signature bytes unchanged to Callosum, without
  parsing or verifying them. Record only statement SHA-256 and decoded length
  in the additive config-plan audit table (migration 12).
- Add sequence-checked `consent.report_unverified` to reopen an unexpired card
  atomically, invalidate its old current answer and push it again. Preserve
  person lifecycle outbox history with round-aware uniqueness and delivery order.
  Expose the same nonzero `round` in phone and requester records so a reopened
  card supersedes a final copy of the same id; omit it on the initial round.
  Retain prior
  answer audit metadata; each new answer increments `answer_seq`.
- Add reader-first phone/requester contracts and checksum-pinned, real-handler
  samples in `test-vectors/config-plan-v1/`.

## 0.18.4 (ck-cingulate)

- Add fixed, log-only refusal reasons to distinguish invalid requests, including
  agent and console mismatches. Refusal messages and statement bytes remain
  private, and caller replies are unchanged.

## 0.18.3 (ck-cingulate)

- Install a log subscriber at start, writing INFO and above to stderr, which the
  daemon captures as the module's log. Without one, every log line, including
  the per-refusal line from 0.18.2, was dropped.

## 0.18.2 (ck-cingulate)

- Log one line per refusal: method, refusal code, the caller's daemon-stamped
  principal and scope, the elicitation kind and id, and vault request ids.
  Request content and refusal messages are never logged.

## 0.18.1 (ck-cingulate)

- Accept worker secret-use statements naming the agent in the daemon's
  `on_behalf_of_agent` route stamp, as well as null. For non-worker scopes,
  statements must still exactly match the stamp's `agent_id`.

## 0.17.0 (ck-cingulate), 0.8.0 (cingulate-decode), 0.9.0 (cingulate-vectors)

- Advertise `consent-card-explanations/v1`. Accept optional `explanation` and
  `changes` author text on package and flow-install approval cards, with
  core-supplied labels of up to 64 Unicode scalar values and text of up to
  8,192 UTF-8 bytes. Refuse empty values and control characters U+0000–U+001F
  and U+007F–U+009F other than newline, naming the affected field.
- Persist both objects verbatim in existing card JSON and return them on get
  and pending-list readbacks; omit absent objects and keep author text out of
  push pointers and the durable notice outbox. No schema migration is needed.
- Add checksum-pinned, handler-generated phone and desktop samples, decoder
  boundary tests, restart/old-record compatibility and notice privacy coverage.

## 0.16.2 (ck-cingulate), 0.7.1 (cingulate-decode)

- Accept local and forwarded `ck-secret-use-statement/v3` and
  `ck-secret-flow-statement/v3` statements for extended API-key rules and login
  origins. Keep closed shapes, enforce v3 kind/shape agreement, and retain the
  existing forwarded-asker grammar and serving-vault exclusion.
- Refuse legacy/extended shape and version mismatches. Flow statements reserve
  the v3 statement tags for extended scopes and the v2 tags for forwarded
  requests, matching the vault contract. Local legacy flow ids remain unchanged.
- Fix flow cards accepting statements from different serving vaults: every
  statement must name the same secret home, for v1, v2 and v3 alike.
- Pin both claustrum `secret-multi-host-vectors-v1` statement samples byte for
  byte and cover all sixteen approval-required cases through filing, phone
  projection and answer binding. Envelope handling, v1/v2 vectors and existing
  card wording are unchanged; Cingulate relays scopes rather than rendering them.

## 0.8.4 (cingulate-vectors)

- Added the `permissions/v1` provider `provider-list-grant-sources` vector:
  four worker grants with `person`, `head_grant`, `head_policy` and `unknown`
  sources. The unknown-source grant's time is bounded by an earlier store
  migration; the other grant times are exact.
- Linked the optional `source` and `granted_at_bound` fields to the vector and
  refreshed the corpus checksums and pins. Other generated corpora remain
  byte-identical.

## 0.8.3 (cingulate-vectors)

- Added `permissions/v1` provider grant/denial listing and federated precedence
  vectors for standing denials, with the decision-table schema and refreshed
  checksum pins. Other generated corpora remain byte-identical.
- Added a test-only four-step precedence evaluator and aggregator coverage for
  unchanged `effect` relay and effect-sensitive listing versions. No
  `ck-cingulate` production code changed.

## 0.16.1 (ck-cingulate), 0.8.2 (cingulate-vectors)

- Display daemon-stamped remote agent and flow names beside their ids on
  federated consent cards and permissions labels. Persist valid names in card
  subjects, including phone and watch projections; drop invalid display text
  without refusing the caller. No name enters card ownership or grant matching.
- Pin subc-client-rs 0.38.2 and subc-protocol 0.36.2 (and the required transitive
  subc-control 0.38.2). Preserve existing unnamed wording byte for byte.
- Add the handler-generated named federated permissions sample, refresh corpus
  checksums, and cover renames, omitted names, distinct ids and unsafe names.

## 0.16.0 (ck-cingulate)

- Adopt exact subc-client-rs and subc-protocol 0.36.0 pins and declare
  `scope-federated/v1`. Consent subjects and operator device classes come from
  federated daemon stamps, never local agent resolution or harness text.
- Keep carried federated cards collectable after route loss and scope recreation
  by the same admitted provider and canonical paired subject. Local requester
  ownership remains scoped by owner, reference and epoch. Run cards retain one
  immutable, recoverable answer per elicitation and offer only single-use consent.
- Add computer-first remote card wording, federated permissions holder selectors,
  provider liveness rules and handler-generated reader vectors. Cingulate still
  holds no standing grants and relays only rows supplied by providers.

## 0.15.3 (ck-cingulate)

- Fill absent module-holder labels in `permissions.list_all` from every registered
  module's catalog `display_name`, preserving provider labels and other holder
  kinds. Names enter the snapshot before hashing, so renaming a holder changes
  the conditional-read version. Add a handler-generated three-row app vector.
- Upgrade subc-client-rs to 0.34.3 and subc-protocol to 0.34.5 (with transitive
  subc-control 0.35.1). Keep handle requests for revoke: only trusted, opted-in
  `route_busy` refusals may retry, never stale channels or uncertain outcomes.
  Lost replies, including the SDK's new completion-failed `OutcomeUnknown`,
  still report `module_unreachable`.

## 0.15.2 (ck-cingulate)

- Pending permission asks now settle as `access_asker_gone` when the daemon
  confirms the stamped asking session has ended, including asks already on the
  user surface. Settlement retracts phone cards and uses the existing notice
  outbox. Asker checks are paged, time-bounded and backed off on uncertain
  liveness; a live or unreachable session never grants or settles an ask.

## 0.15.1 (ck-cingulate), 0.8.1 (cingulate-vectors)

- Presence summaries and routing now come from `cortexkit-presence` 0.1.0 on
  crates.io, which core also uses, so both read one copy of the rules. The
  in-repository `cingulate-presence` crate is removed. Its code moved
  unchanged, and every presence sample regenerates byte for byte, so the
  `presence-v1` folder and its checksums are untouched. Its README still names
  the old crate, which is where those bytes were first generated.

## 0.15.0 (ck-cingulate), 0.1.0 (cingulate-presence), 0.8.0 (cingulate-vectors)

- Apps can report where the person is through `presence.report`. Reports replace
  the previous report for that phone or local app, expire within two minutes,
  and stay only in memory. The daemon route decides who may report and the
  device kind; only a local app under the development switch names itself. No presence data reaches the consent store, outbox or backups.
- Core and local operator apps can read `presence.get` or stream
  `presence.watch`. Active phones take precedence over computers. Watched chats
  merge inline item kinds and newest report times across active apps. Changes
  coalesce for 250 ms; timestamp-only refreshes do not emit a frame. Expiry uses
  the nearest deadline, not polling.
- The new pure `cingulate-presence` crate shares summaries and delivery routing
  with core, including recent inline suppression. Consent card streams are
  unchanged. Production-generated, checksum-pinned samples cover the contract.
- Upgrade the subc SDK to 0.33.1 and protocol to 0.34.0 so verified operator-app
  stamps reach the handler; migrate bind constructors to harness/session and
  the real-daemon fixture to daemon 0.39.0. `cingulate-decode` is unchanged.
- Declare `bind-no-project/v1`. Cingulate takes a project only from a session
  scope's stamp, never from the connection, so the daemon no longer fills a
  placeholder folder on routes to it. Cingulate's own routes send no folder,
  as before: the daemon fills `/` for targets that haven't declared
  `bind-no-project/v1`, the value Cingulate used to send itself.

## 0.14.0 (ck-cingulate), 0.7.0 (cingulate-decode), 0.6.0 (cingulate-store), 0.7.0 (cingulate-vectors)

- Retire rich UI approval cards. Installing a tool provider is now the consent
  for its rich UI (the operator's decision of 31 October 2026), so there is no
  separate rich UI approval. Remove the `rich_ui_approval` kind, its requester
  admission, approval-specific answer validation, device visibility,
  notifications, the revocation operation and the advertised capability. There is
  no compatibility handling: a request naming the retired kind meets the ordinary
  requester admission and request validation, so an admitted requester gets
  `elicitation_unknown_kind` and Occipital, no longer admitted, gets
  `elicitation_requester_refused`. Unknown client feature tokens are still
  ignored, so released phones can continue sending `rich-ui-approval`.
- Migrate the store schema from 9 to 10 in one forward migration: drop
  `rich_ui_device` from records and watch history and remove the `revoked`
  state. Remaining records, answer cursors, secret-use visibility and watch
  history are preserved. The migration converts nothing: it requires that the
  store holds no `revoked` row and no rich UI approval payload, pruned
  tombstones included. A store that does fails the migration and Cingulate
  doesn't start. Both production stores were checked on 31 October 2026 and
  hold neither.
- Remove the rich UI vector generator, support, tests and corpus from the working
  tree. The published `rich-ui-approval-v1` tag keeps them. Remove the
  corresponding requester and phone contract sections. Decoder public types
  change incompatibly. On 31 October 2026 no other CortexKit repository depended
  on `cingulate-decode`, and it had never been published to crates.io.

## 0.13.5 (ck-cingulate)

- Notify core about person cards filed without a session scope too, such as the
  install cards core files for its own flows. Their `escalated`, `settled` and
  `withdrawn` notices omit `asker` and `head`; everything else is unchanged, and
  scoped cards' notices keep their exact bytes. Until now these cards queued
  nothing, so they never pushed to the phone. Pending ones get their notice once
  on startup. Requires a core that accepts a notice without `asker`.

## 0.5.3 (cingulate-store)

- Make a person-card notice's `asker` optional and omit it for cards with no
  stamped scope. Scoped bodies are byte-identical to 0.5.2.

## 0.13.4 (ck-cingulate)

- Notify core when a phone-answerable card with a daemon-stamped asker is filed,
  answered, withdrawn or expired, so consent, secret-use, flow-install and rich UI
  cards can push to the person. Include only the attested subject and routing
  metadata, never card text or vault statements. Console-only cards do not push.
- Leave unscoped card filing unchanged and log its id and attested principal once,
  without request text; those cards have no session to address for a core notice.
- Deliver pending cards from before the upgrade once on startup through the
  existing durable outbox. Permission-ask notice bytes and routing are unchanged.
- Attribute a worker's notice to a head only when the daemon confirms the
  same-owner parent link. Do not start empty delivery tasks that keep a stopped
  module's store lease alive, or open a backfill write transaction with no missing
  notices.

## 0.5.2 (cingulate-store)

- Queue person-card notices in the filing and settlement transactions, supersede
  undelivered opening notices, and backfill pending cards idempotently on open.
  Keep the worker's attested parent privately for notice routing. No schema change;
  older binaries can still open the store.

## 0.6.3 (cingulate-vectors)

- Adapt the record test identity to the optional attested parent field. Existing
  phone projections and permission notice goldens remain unchanged.

## 0.13.3 (ck-cingulate)

- Show `<agent> in project <name>` on consent subjects when the filing route's
  daemon stamp carries a project id. Entorhinal resolves aliases before the name
  lookup; gone projects and unavailable reads show the raw stamped id. Card
  `scope` remains opaque filer text, and subjects without a stamped project are
  unchanged. Store and serve the same composed subject in the existing string.
- Cache the registry's project names for one minute. Cap the whole project-name
  lookup at 500 ms while running it alongside the agent-name lookup. A failed
  project lookup falls back to the stamped id without refusing the card; the
  project name is display-only and does not affect authorization.
- Opt into `scope-workdir/v1` so the daemon forwards `project_id` (and `workdir`)
  on bind stamps; this changes attribution only, not route admission. Upgrade
  protocol 0.32.5 → 0.33.5 and client 0.30.1 → 0.32.12 for the stamp, with control
  0.32.1 → 0.33.4 transitively. Test against daemon 0.38.0 (from 0.36.14) and
  transport 0.14.1 (from 0.13.0), matching their compatible dependency lines.

## 0.13.2 (ck-cingulate)

- Open ordinary operator cards to daemon-stamped `Principal::Direct` local
  programs during development with the code-only `DEVELOPMENT_LOCAL_OPERATOR`
  switch. Local programs can list, get, answer and watch cards without a device
  fingerprint. Permission answer audits retain the real principal `direct`.
  Set the switch to false before public release.
- Keep secret-use cards, flow installs carrying secrets and device-bound rich UI
  approvals hidden and unanswerable locally. Simulators, unverified callers and
  other reserved modules gain no operator authority.
- Preserve local callers' requester operations: `consent.get` selects the operator
  projection only for the `elicitationId` form, and permission requester operations
  keep their ownership checks. Live daemon coverage follows the development switch
  without granting a local caller phone identity.

## 0.5.1 (cingulate-store)

- Accept explicitly route-authorized operator answers on the permission user leg,
  preserving the real audit principal and optional device. Existing phone answers
  remain valid; head-leg and all other answer checks are unchanged.

## 0.13.1 (ck-cingulate)

- Accept v2 vault statements. When an agent or flow on another paired computer
  asks for a secret, the home computer's vault writes the usual statement plus
  `asking_member_id`, the computer that asked, and marks it
  `ck-secret-use-statement/v2` or `ck-secret-flow-statement/v2`. Cingulate now
  files and answers these on `secret_use` and flow-install cards exactly as it
  does v1: same bytes rule, same envelope check, same recorded fingerprint and
  expiry.
- Refuse, with the existing codes: a v1 statement carrying `asking_member_id`
  (even `null`); a v2 statement without it, or with anything other than
  `fed-computer:` and 32 lowercase hex characters; an asking computer equal to
  the serving vault's `member_id`; a version from the other statement family;
  and a card whose statements name different asking computers or mix v1 and v2.
- v1 statements, stored answers and every existing vector are unchanged. New
  corpora `secret-use-approval-v2` and `flow-install-secrets-v2` hold the
  vault's v2 vectors (Claustrum `af71c16`, copied byte for byte) and phone,
  filer and refusal samples generated by Cingulate's own handler.

## 0.13.0 (ck-cingulate)

- Advertise `flow-install-secrets/v1`: core may attach paired `flow_identity` and
  `secrets` fields to one `flow_install` card. Validate the vault's canonical
  flow statements, exact installed-version identity, unique request ids and
  version-only duration, leaving all other install fields opaque.
- Secret-bearing install cards use the existing supported-phone gate and
  envelope/answer recording. An install requires every statement exactly once,
  duration `version`, zero grant expiry and the answering phone's fingerprint;
  declines require no envelope. The card expires denied at the earlier filed
  or statement deadline, including when core omits its expiry.
- Add generated filing, phone, allow, decline and refusal vectors based on
  Claustrum `1ee946f` goldens. Existing corpora remain unchanged. No storage
  migration: reuse the JSON records, answer binding and secret visibility flag.

## 0.6.2 (cingulate-vectors)

- Extend the `permissions/v1` contract with grants held by an installed flow
  version (`holder.kind: "flow"`: `flow_id`, `flow_version`, `flow_install_id`,
  no agent id and no expiry, listed only in unfiltered reads) and with the
  optional `methods` row field limiting an API-key grant. A reader keeps a row
  whose holder kind it does not know and never shows it as operator-held.
- Add the matching `provider-list` and `provider-list-after-expiry` rows
  (invented ids and labels) and anchor `holder` with `.jcs` and `.sha256`. No
  runtime behaviour change: the aggregator already relays provider rows
  unchanged.

## 0.6.1 (cingulate-vectors)

- Add filer-side `secret_use` reply vectors in `test-vectors/secret-use-approval-v1/`
  for AFT and Cerebellum decoder builders, all produced from the real handler:
  filing, repeat filing, pending/allowed/partial/declined/expired awaits, and
  four filing refusals. No behaviour change.

## 0.12.0 (ck-cingulate)

- Add `secret_use` cards for vault agent-secret approvals, filed only by scoped,
  daemon-attested AFT and Cerebellum routes. Closed canonical vault statements
  bind the agent, request ids and earliest expiry; duplicate filings are
  idempotent and request ids cannot be reused for a different card.
- Advertise `secret-use-approval/v1`. Only fingerprinted Callosum phone routes
  with `secret-use-approval` can list, get, watch or answer these cards, including
  declines. Watch privacy survives payload pruning. Notifications contain only
  generic card pointers, never secret names, hosts or agent ids.
- Bind allows to the exact canonical envelope, answering device, statement
  digests and offered duration. Persist per-item allow/decline decisions and the
  envelope SHA-256 for matching the vault grant/audit; omitted items decline.
  Both choices refuse after the earliest request expiry. Cingulate does not
  verify signatures or replace the vault's approval checks.
- Release cingulate-decode 0.6.0 (closed statement/envelope decoding),
  cingulate-store 0.5.0 (migration 9, durable request-id reservations and answer
  binding), and cingulate-vectors 0.6.0 (vendored vault goldens and real served
  single/batch phone records with regeneration and refusal tests).

## 0.11.2 (ck-cingulate)

- Wire production agent status reads through Entorhinal's typed `agent.resolve`:
  retired and merged subjects refuse `consent_retired`; unknown identities and
  unavailable reads still show the raw agent id. Lookups have a 500 ms deadline,
  a bounded 60 s cache, and rate-limited, id-free failure warnings.
- Resolve generic and permission-card display names from Entorhinal's typed
  `agent.fleet_identity` roster, refreshing with its opaque token and once on a
  name miss. Unchanged replies retain the roster; full replies replace it.
- Still check retirement when a name read fails, reserving time for status within
  the lookup deadline. Roster-derived results expire with the roster rather than
  extending its 60 s live-status cache window.

## 0.11.1 (ck-cingulate)

- Read Callosum's `computer` device class: a `fed-computer:<fingerprint>` route
  answers a `rich_ui_approval` card bound to that fingerprint, as `fed-mac:` did.
  Both spellings are read until no computer runs a Callosum build from before
  the rename. Neither is the operator surface; that stays `fed-phone:` only.

## 0.11.0 (ck-cingulate)

- Add typed, fail-closed `rich_ui_approval` cards requested only by stamped
  `reserved:occipital`. Grants require an exact `bindDigest`; mismatches refuse
  `approval_digest_mismatch`, and other kinds reject the field as `invalid_params`.
- Gate phone list/get/watch/answer with `rich-ui-approval` and the intended
  device fingerprint. Featureless answers refuse
  `elicitation_rich_ui_approval_required`; wrong-device reads and answers behave
  exactly as unknown IDs. This kind never emits notifier pointers.
- Add owned, idempotent `consent.revoke {elicitationId}` for granted approvals,
  terminal `revoked` state and `revokedAtMs`. Withdrawal is unchanged.
- Migration 8 extends the state constraint while preserving answer cursors and
  triggers, and retains device visibility on change-log rows even after pruning.
  Record fed-route answering fingerprints for generic cards and permission attempts.
- Pin complete served states, feature gates and bound-answer/refusal samples in
  `test-vectors/rich-ui-approval-v1/` (removed in 0.14.0; kept at the
  `rich-ui-approval-v1` tag); document phone and requester contracts.

## 0.10.0 (ck-cingulate)

- Add `consent.watch_pending`, a live stream of phone-visible card changes that
  replaces polling `consent.list_pending`. It is declared with watch delivery in
  the manifest, admitted exactly like `consent.list_pending`, and streams
  `reread`, `changed` (the phone `consent.get` projection) and `removed` items
  with an opaque `{instance, version}` object cursor. A usable cursor replays
  every card changed after it, at its latest change, in order; a missing,
  foreign, future or compacted cursor starts with `reread`. Items over 192 KiB
  become `reread`. At most 16 watches are open (`watch_capacity` beyond); they
  end on unsubscribe, route close, module drain and connection end; a reader
  more than 256 changed cards behind gets `reread` and the watch ends.
- Migration 7 adds the change log: one row per committed change to a card or
  permission ask, written by triggers in the same transaction, plus a store
  instance name and a compaction boundary. Sweeps keep the newest 4096 rows.
  The existing pending revision is a single counter and the answer log records
  only settlements, so neither can say which card changed at creation, an
  execution report or a prune.
- Move to subc-protocol 0.32.5, subc-client-rs 0.30.1 and (for tests)
  subc-daemon 0.36.14.
- Pin the stream in `consent-watch-pending-v1` without changing existing corpus
  bytes.

## 0.9.1 (ck-cingulate)

- Write `engram-catalog.json` into the module's data folder on every start, so
  Engram backs up `cingulate/store.db` on a fresh machine without a hand step.
  The bytes are deterministic, an identical file is left untouched, replacement
  is atomic and owner-only (0600), and a failed write warns with the path and
  error without stopping the module from serving.

## 0.9.0 (ck-cingulate)

- Accept execution reports after requester acknowledgment while the answered card
  is retained; requester get, await and answers still hide acknowledged cards.
- Backstop retained, answered generic consent cards without a report when their
  stamped asker session has definitely ended. Record `approved_not_executed` with
  reason `session_ended`, using bounded maintenance passes and conservative scope
  liveness. Unknown, unsynced and unreachable scopes are left alone.
- Preserve requester report replacement, including clearing an omitted reason.
  The backstop never overwrites any report; a requester report always replaces
  the backstop, including when they race.
- Pin requester and phone backstop projections in `consent-session-ended-v1`
  without changing existing corpus bytes. No store schema change.

## 0.8.0 (ck-cingulate)

- Make `expires_in_ms` optional and advertise `consent-no-expiry/v1`. Without a
  lifetime, cards remain pending until answered or withdrawn; existing explicit
  lifetimes retain their bounds and fail-closed behavior. Migration 6 makes expiry
  nullable without rewriting cards, settlements, revisions or answer cursors.
- Order every pending card oldest first by creation time then id, including
  permission asks. Serve JSON object cursors `{created_at_ms, elicitation_id}`;
  accept the prior expiry-keyed object for one release by resolving its card.
- Accept an optional open-set `reason` code with `approved_not_executed`, store it
  with the execution report, and project `execution_reason` to requesters and
  `executionReason` to the phone. Refuse malformed or inappropriate reasons.
- Add served no-deadline, mixed-list and execution-reason vectors while retaining
  all existing corpus bytes.

## 0.7.1 (ck-cingulate)

- Add optional `single_use` to generic consent requests and advertise
  `consent-single-use/v1`; providers must check the running module's
  `catalog.list` capabilities before sending the field because older Cingulate
  versions reject unknown request fields.
- Include `requester_ref` on core `consent.outcomes` records and advertise
  `consent-outcomes-late/v1` for outcomes that report `late: true` when settlement
  follows a committed detach. Keep `requester_ref`, `single_use` and `late` off
  phone projections and add dedicated served vectors; existing vector sets remain
  byte-identical.

## 0.7.0 (ck-cingulate)

- Keep settled generic consent cards readable through phone `consent.get` after
  requester acknowledgment until the existing 24-hour retention prune. Keep
  requester get, answer feeds, pending lists, and pruning behavior unchanged, and
  continue to refuse phone answers on settled cards with `conflict`.

## 0.6.1 (ck-cingulate)

- Keep permission cards readable through phone `consent.get` after they have
  been presented to the user.
  Project user answers as `answered` with the selected choice and original
  options; project other endings as `withdrawn` without a user choice. Pending,
  requester, core and head projections and first-answer-wins are unchanged.

## 0.5.8 (ck-cingulate), 0.5.8 (cingulate-vectors)

- Let the head that escalated a worker tool-permission ask deny it while the user
  has not answered. Require the exact recorded escalator identity, never accept
  a head grant after escalation, and retain first-settlement-wins, phone card
  retraction and durable answer audit. Add served vectors without changing
  existing scenario bytes.

## 0.5.7 (ck-cingulate), 0.5.7 (cingulate-vectors)

- Let Prefrontal Core withdraw tool-permission asks whose recorded asker scope it
  owns when a worker run finishes, fails or is cancelled. Audit the withdrawing
  principal and add served owner, non-owner and already-settled withdrawal vectors
  without changing existing corpus bytes.

## 0.5.6 (ck-cingulate), 0.5.6 (cingulate-vectors)

- Add phone-only human names for Cingulate-admitted requester principals
  (`reserved:basal`, `reserved:aft`, `reserved:plexus`, `reserved:cerebellum`,
  `reserved:broca`, `reserved:entorhinal`, `reserved:prefrontal-core`); omit
  `direct` and unknown ids. Preserve raw `requesterLabel` and requester/core
  projection bytes. Regenerate affected phone vectors and pins.

## 0.5.5 (ck-cingulate), 0.5.5 (cingulate-vectors)

- Add served phone vectors for Basal's three flow-decision approval cards.
  Preserve the supplied request bytes and pin the phone-visible choices and labels.

## 0.5.5 (ck-cingulate), 0.5.4 (cingulate-vectors)

- Serve escalated permission asks to the phone with state `pending`. Shipped
  phones keep and answer only cards whose state is exactly `pending`, so the
  `pending:user` state hid them. The requester and core projections still report
  `pending:user`.

## 0.5.4 (ck-cingulate), 0.5.3 (cingulate-vectors)

- Make worker tool-authorization requests decodable on existing phone builds with
  plain-text prompts, human option labels and facts. Group worker cards under the
  supervising agent's identity and display name. Add the same descriptive fields
  to informational macOS folder-permission cards without adding answer buttons.
  Preserve requester projections and decline defaults; publish the served
  `access-escalated-phone-*` fixtures for escalation and a phone's one-time grant
  without changing existing requester or other corpus bytes.

## 0.5.3 (ck-cingulate), 0.5.2 (cingulate-vectors)

- Add the optional `source` and `dry_run_text` human-readable card fields for
  installation and package approvals, with closed shape, size and plain-text
  validation. Preserve them in requester and phone readbacks and advertise the
  `consent-card-text/v1` capability; add real-handler served vectors.

## 0.5.2 (ck-cingulate, cingulate-vectors)

- Allow `reserved:broca` to raise generic consent requests only; restrict its
  follow-up operations to the owner who raised each request. Add served vectors
  for Broca requests and the refusal of a non-consent request.

## 0.5.1 (ck-cingulate)

- Expire flow-decision cards without recording a selected choice, matching the
  consent contract for every card kind.

## 0.5.0 (ck-cingulate, cingulate-vectors)

- Serve the operator's permissions inventory by discovering `permissions/v1`
  catalog capabilities and concurrently reading each provider. Preserve named
  unreachable/unsupported gaps, sorted module ids, RFC 8785 SHA-256 versions and
  conditional reads. A catalog outage refuses rather than claiming no grants.
- Route revokes once to the grant's provider, preserve provider refusal codes,
  and report lost replies as `module_unreachable` with an unknown revoke outcome.
  Close each per-call provider route on completion or cancellation, without
  sharing routes across calls. Real-daemon tests pin cleanup after repeated
  reads and a refusal, and consent/health responsiveness during a provider timeout.
  Admit phone mutations and phone/simulator queries from stamped Callosum routes,
  plus the local `direct` route; leave consent admission phone-only.
- Pin additive real-handler permissions vectors without changing existing vector
  bytes, and align the generic-consent operation list with its three reserved
  requesters, including Entorhinal.

## 0.4.0

- Allow the Plexus requester to create and manage its own generic `consent`
  cards. Cingulate takes each card's requester and subject identity from the
  daemon route stamp, not request params, and refuses other kinds. Add its
  consent-request and non-consent-refusal examples to the v2 corpus.

## 0.3.0

- Pin Cerebellum's generic-consent-only admission and owner-scoped requester
  operations with real-handler coverage; identity remains daemon-attested.
- Add optional printable-ASCII `requester_ref` correlation for generic consent.
  Preserve it in durable requester records and feeds, exclude it from phone
  cards, and keep it independent of pending-card deduplication.
- Publish additive requester v2 vectors without changing any v1 bytes. Existing
  JSON records accept the absent field, so no store schema migration is needed.

## 0.2.0

- Add AFT-only tool permission asks, worker-to-head routing from daemon stamps,
  policy-limited core relays, escalation to the phone, first-settlement-wins and
  durable answer-attempt audit. Neither the supervising-session nor the user
  answer path expires.
- Add informational macOS folder permission cards, deduplicated while open.
- Add restart-safe call-key replay, principal-only withdrawal and read-only,
  re-awaitable waits with caller bounds.
- Track parent scope liveness through the daemon's `scope.describe`; route loss
  and unknown liveness never imply a head has ended.
- Deliver five structured core notices through a durable, deduplicated outbox.
  Retry transport failures without blocking mutations; record unclaimed results
  and treat definitive missing heads as named refusals.
- Migrate version-3 stores forward to version 4 without rewriting existing cards.
  Preserve existing contracts and corpora; publish requester and phone v2 plus
  a SHA256-pinned served permission corpus.
