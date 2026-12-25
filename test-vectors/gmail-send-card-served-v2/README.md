# Gmail send card served v2 samples

Real responses from the Approvals handler to the recorded requests of Service
Connections `email-send-v1.4` (`calls.json`) and its `always-allow.json`, on the
same scratch store, fixed clock and deterministic preview challenge source as
`transient-preview-once-v1`. Sample challenges must not be used in production.
Every name, address, device id and account id is invented.

As in `gmail-send-card-served-v1`, local cards are filed on a daemon-stamped
`reserved:plexus` route for a head agent, so `subject.label` resolves to `Cedar`
and `scope` (`operation`, `connection_id`, `computer`) passes through unchanged.
The filing module is shown to apps as `requesterName: "Service Connections"`.
The paired-computer card is filed on the daemon-stamped route of the paired
computer `Juniper` with remote claim `Sage`, carries no `scope`, and gets its
subject and prompt from those stamped facts. In `email-send-v1.4` the preview
`label` is `Email`, local cards have `title` `Send email with Gmail` and `prompt`
`Send this email with Gmail?`, and `single-recipient` leaves `Cc` and `Bcc` out of
the preview text because nobody is in them. Addresses in the preview text appear
only in the filings and `phone-preview-open` files, never in card reads.

On `always-allow-*`, the filed options in order are `approve` ("Send", `once:
true`), `always_exact` ("Always allow emails to zoe@example.com", grant with
`require_presence: true`) and `deny` ("Don't send"). Only `always_exact` carries
`require_presence`. Pending cards serve it with `require_presence: true` only to
readers declaring `option-presence`; settled cards list all three options to
every app without `require_presence`. A lasting rule may only be saved from a
requester read holding `answered_choice_id: "always_exact"` and `presence:
"verified"`.

Emails are [everyday cards](../../docs/contracts/consent-requester-v2.md#everyday-cards-0770):
the filings have `everyday: true`, and here the person's setting asks for a tap.
So pending cards have no `requirePresence`, and "Send" needs no check.

## Files

- `filing.json`: local Send-once card request from `calls.json`, unchanged.
- `filing-reply.json`: handler reply to `filing.json` with its `elicitation_id`.
- `phone-list.json`: phone `consent.list_pending` declaring both preview features.
- `phone-get.json`: phone `consent.get` declaring both preview features; shows `once` and `complete` and marker-only `transientPreview` with label `Email`.
- `phone-get-preview-only.json`: phone `consent.get` declaring only `transient-preview`; omits `once` and `complete`.
- `paired-desktop-get.json`: paired Desktop `consent.get` of the same pending card, equal to `phone-get`.
- `local-desktop-get.json`: local Desktop `consent.get` of the same pending card, equal to `phone-get`.
- `phone-preview-open.json`: phone `consent.preview_open`; returns the full preview text and label `Email` plus the `challenge`.
- `phone-answer.json`: phone `consent.answer` approving `approve` with the preview challenge, without `userPresence`.
- `requester-get.json`: requester `consent.get` after approval; shows `answered_choice_id`, `preview_digest` and no `presence`.
- `single-recipient-filing.json`: local request with only `zoe@example.com` in `To`; `scope` is present.
- `single-recipient-filing-reply.json`: handler reply to `single-recipient-filing.json`.
- `single-recipient-phone-get.json`: phone pending read of the single-recipient card, equal to the paired and local Desktop pending reads.
- `single-recipient-paired-desktop-get.json`: paired Desktop pending read of the single-recipient card.
- `single-recipient-local-desktop-get.json`: local Desktop pending read of the single-recipient card.
- `single-recipient-phone-preview-open.json`: phone opened preview of the single-recipient card; its header has `From` and `To` then `Subject`, with no `Cc` or `Bcc` lines.
- `federated-filing.json`: paired-computer request from `calls.json`, without `scope`.
- `federated-filing-reply.json`: handler reply to `federated-filing.json`.
- `federated-phone-get.json`: phone pending read of the paired call, showing `Juniper · Sage` subject and rendered prompt and no `scope`.
- `federated-paired-desktop-get.json`: paired Desktop pending read of the paired call, equal to `federated-phone-get.json`.
- `federated-local-desktop-get.json`: local Desktop pending read of the paired call, equal to `federated-phone-get.json`.
- `federated-phone-preview-open.json`: phone opened preview of the paired call, with full text and label `Email`.
- `always-allow-filing.json`: `consent_request` from `always-allow.json`, unchanged; three options with `require_presence: true` only on `always_exact`.
- `always-allow-filing-reply.json`: handler reply to `always-allow-filing.json`.
- `always-allow-phone-get.json`: phone `consent.get` declaring `transient-preview`, `transient-preview-once` and `option-presence`; all three options in filed order, `require_presence: true` on the second, no card-level `requirePresence`.
- `always-allow-paired-desktop-get.json`: paired Desktop `consent.get` with those three features, equal to `always-allow-phone-get.json`.
- `always-allow-local-desktop-get.json`: local Desktop `consent.get` with those three features, equal to `always-allow-phone-get.json`.
- `always-allow-phone-get-without-option-presence.json`: phone `consent.get` declaring only the two preview features; two options (`approve` with `once: true`, `deny`), `always_exact` left out.
- `always-allow-phone-preview-open.json`: phone `consent.preview_open` on the `always-allow` card; full text, label `Email` and `challenge`.
- `always-allow-phone-answer-unverified.json`: phone `consent.answer` for `always_exact` with the preview challenge and no `userPresence`; refused `elicitation_presence_required` and the card stays `pending`.
- `always-allow-phone-answer.json`: phone `consent.answer` for `always_exact` with `userPresence: "verified"` and the preview challenge; accepted with `answeredChoiceId: "always_exact"` and `presence: "verified"`.
- `always-allow-requester-get.json`: requester `consent.get` after `always-allow-phone-answer`; holds `answered_choice_id: "always_exact"` and `presence: "verified"`, matching `always-allow.json`'s `answer`.
- `always-allow-local-desktop-answer.json`: another pending card of the same filing answered on the local Desktop without `userPresence`, with `operator_confirm` recording the daemon `operator.confirm` question whose `summary` is the option's label.
- `always-allow-phone-answer-send.json`: another pending card of the same filing answered with `approve` ("Send") on the phone with preview challenge and no `userPresence`; accepted with `answeredChoiceId: "approve"` and no `presence` (the generator also checks that no `operator.confirm` was sent).
- `README.md`: this description and reproduction instructions.
- `SHA256SUMS`: SHA-256 of `README.md` and every `.json` sample above.

`always-allow-local-desktop-answer.json` and `always-allow-phone-answer-send.json`
are filed from the same `always-allow.json` request as `always-allow-filing.json`
into their own fresh stores, so each also receives `el_1`; each opens the preview
on the answering route first to obtain that route's `previewChallenge` (the
deterministic sample challenge matches `always-allow-phone-preview-open.json`).
Local and paired Desktop apps do not run their own presence check: they send the
answer and Approvals asks the daemon, which is why `operator_confirm` appears only
in `always-allow-local-desktop-answer.json`.

From the workspace root, regenerate or compare without writing:

```sh
cargo run -p cingulate-vectors --example generate_gmail_send_card_v2_vectors --locked
cargo run -p cingulate-vectors --example generate_gmail_send_card_v2_vectors --locked -- --check
```
