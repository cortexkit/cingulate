# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/cortexkit/cingulate/security/advisories/new>). Do not open a public issue,
pull request or discussion for a suspected vulnerability.

Include what you found, the commit or release it affects (`ck-cingulate --version` prints both
the version and whether the development feature below is compiled in), and the steps or a
proof of concept that reproduce it. A local reproduction with a scratch store and the test
vectors in this repository is enough; please do not test against someone else's machine or
devices.

## What Cingulate is trusted to do

Cingulate is the permission-card module of the CortexKit stack. It runs on the user's own
machine as a module supervised by the subc daemon, stores consent cards, shows them to the
user's answering surfaces, and records the first answer. Its guarantees:

- **Silence never grants.** Every actionable card has a decline default and `on_expiry: deny`.
  Expiry and withdrawal never grant. An unreachable surface, a wait timeout or an error can
  leave a card pending; they are not approval and do not necessarily settle it. Informational
  macOS cards have no answer options. A settled card keeps its first outcome, except that a
  config-plan verification failure can reopen the card for a new answer round.
- **Identity comes from the daemon.** The requester, the subject agent and the answering surface
  are read only from the route stamp the subc daemon attaches to each connection. A requester,
  subject or device named in a request body is never trusted. Each card kind has a fixed list
  of principals allowed to file it.
- **Only operator surfaces answer.** An ordinary card is answered from one of three places:
  a paired phone, the Alfonso desktop on another computer that you paired, or a desktop app
  on this computer that the daemon recognises as the operator app (its `operator_app` stamp).
  Both paired devices arrive on a `reserved:callosum` route. The daemon attests the
  device-class string that Callosum sets there: `fed-phone:` or `fed-app:`, or the peer class
  `phone` or `app` of a federated scope. So whoever controls a second computer that you paired
  can answer cards there; unpair a computer you no longer trust. A requester can never answer
  its own card through its requester route, and a simulator or a paired computer without the
  app cannot answer.
  Tool-permission asks have a separate supervising-agent stage. Prefrontal core (the
  orchestrator) can forward that agent's decision. Cingulate checks the reference
  identifying the supervising agent's running session, that session's generation
  (epoch), and the agent id against the parent identity stamped by the daemon when
  the worker filed the ask.
  An allow at that stage requires the filing tool provider to have recorded that the
  supervising agent already holds permission for the requested tool action. Otherwise
  that agent may deny or escalate to the person. This does not let requesters answer
  their own ordinary cards.
- **Vault grants come from the vault.** Secret-use cards (including local use),
  secret-bearing flow installs, and manifest-binding cards require a paired phone, a paired
  desktop or the daemon-trusted Alfonso desktop on this computer, and the matching client
  feature. An Allow from a paired device carries the exact envelope it already submitted to
  the vault. The desktop on this computer asks the vault first and
  sends only the choice after the vault approves. The vault requires this to be its home
  computer, desktop confirmation to be enabled, and the daemon to have confirmed the person.
  A Cingulate answer alone cannot grant vault access. Config-plan cards are
  answered with a signed statement, from a phone, a paired desktop or the Alfonso desktop on
  the computer itself. Callosum verifies the statement and signature; a failed check
  reopens the card rather than granting.
- **Phone pushes carry pointers, not content.** The phone notification names a card id and an
  event, not card text or signatures. Structured `session.notice` deliveries are different:
  they can carry content such as option labels, tool paths, notes and subject labels. Treat
  them as private card content, not as content-free notifications.
- **Permission audit is bounded.** Unprivileged answer routes never write permission audit records.
  Authorized rejected attempts retain fixed reason codes and, for malformed bodies,
  byte lengths rather than raw params. Each ask retains at most 32 attempts with
  a dropped count; upgrades normalize historical records atomically as well.

## What Cingulate never does

- **It never decrypts sealed inputs.** A `sealed_text` card carries a one-time public key; the
  answering surface encrypts the typed text to that key, and Cingulate stores the ciphertext
  and hands it only to the card's filer. Cingulate has no decryption key and no runtime dependency on
  HPKE (the hybrid public-key encryption scheme the inputs are sealed with).
  Releasing sealed inputs is **logical deletion** from live SQLite rows, not secure erasure:
  WAL files, backups and snapshots may retain ciphertext bytes until overwritten.
- **It never retrieves vault secret values.** Secret-use and secret-bearing cards carry the
  vault's signed statements and approvals; Cingulate does not verify the vault's signatures,
  call the vault, or receive the secret value. The vault checks the approval itself.
  Arbitrary requester-authored card text can still contain sensitive information.
- **It never holds standing grants.** "Always allow" lives with each provider that enforces
  it. Cingulate lists and revokes those grants through `permissions/v1`, and revoking only
  narrows authority.
- **It never executes an answer.** Requesters read outcomes and act on them. Cingulate also
  sends structured lifecycle notices to daemon-stamped sessions; it does not execute their text.

## What it does not defend against

Stated plainly, so nobody relies on a property Cingulate does not have.

- **Programs running as the same user.** The subc daemon stamps a plain local program as
  `direct`. A `direct` caller may file an ordinary card (labelled "an unverified local
  process") and may list and revoke grants through `permissions/v1`. Such a program can also
  read the daemon's connection file, the store under the user's data directory and the module's
  memory, as it can for any process of that user. Separate user accounts are the boundary;
  Cingulate does not add one. A plain `direct` route nevertheless has no operator
  authority in Cingulate: it cannot list, watch or answer cards, even its own.
- **A compromised daemon, phone or desktop app.** Cingulate trusts the daemon's stamps and the
  answers that arrive on operator routes. Someone who controls the daemon, a paired phone, a
  paired computer's desktop app or the recognised desktop app here can answer cards.
- **What a requester does with an answer.** A grant answer is a record; the requester decides
  whether and how to act on it, and reports execution itself.
