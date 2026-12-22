# Gmail send card served samples

These are real handler responses to the exact JSON requests in `filing.json`,
`single-recipient-filing.json` and `federated-filing.json`. The requests are the
two local consent calls and the paired-computer call recorded by Service
Connections, `email-send-v1.3`. All agents, addresses,
devices, timestamps, and content here are invented. The scratch store, clock,
device IDs and preview challenge are fixed as in `transient-preview-once-v1`;
sample challenges must not be used in production.

Both local requests are filed on a daemon-stamped `reserved:plexus` route for a
head agent, not a worker. The scope carries the invented `agent-alf`; the fixture
resolver names it `Cedar`, which Approvals serves as `subject.label`. The card
header shows "Cedar asks". The filing does not name the agent. The federated
request is filed by `reserved:plexus` on the daemon-stamped route for a call from
the paired computer `Juniper`, with remote agent claim `Sage`. Its subject and
prompt come from those stamped facts, not from request-body identity fields.

## Filing versus served pending card

The phone and Desktop cards use camelCase for multiword fields. Their values
are projections of the filing fields, not rewritten prose:

| Field | What Approvals serves |
| --- | --- |
| Requester | No requester label is filed. The route supplies `requesterLabel: "reserved:plexus"` and Approvals adds `requesterName: "Service Connections"`. |
| Local subject | No subject is filed. The verified local scope and resolver supply `subject.agentId` and `headAgentId` as `agent-alf` and `subject.label` as `Cedar`. |
| Federated subject | The paired route supplies `subject.federated` and `subject.label: "Juniper · Sage"`; no local agent id is emitted. Approvals renders the filed action phrase as a sentence naming the paired computer and claimant, and adds the paired-computer fact. |
| `title` and `prompt` | The title `Send message on Gmail` and the local question about sending once pass through unchanged. Approvals renders the federated action phrase as `“Juniper” says Fonso Sage wants to make changes in Gmail (Send message)`. |
| Facts and option labels | The three filed facts pass through unchanged. Option IDs, effects, and the labels `Send` and `Don't send` also pass through unchanged. |
| `once` | The grant's `once: true` is served on a pending card when `transient-preview-once` is declared. It is omitted for the preview-only reader and after settlement. |
| Preview label | `What it sends` passes unchanged into `transientPreview.label` and `preview_open.label`. With the once feature, the pending marker reports `complete: true`; the preview-only reader does not receive `complete`. The text is served by `preview_open`, not by the card. |
| Preview digest | No digest is filed or exposed on the phone card. The requester read after answering has `preview_digest`, SHA-256 over RFC 8785 canonical JSON of the filed label and text. |

On the local card, `kind`, `default`, `on_expiry`, `expires_in_ms` (60000),
`late_execution`, `material_damage`, `urgency`, `scope`, and `target` pass through
unchanged in value. In particular, the served `scope` retains the exact keys
`operation`, `connection_id`, and `computer` on every projection. The federated
filing has no `scope`, and Approvals does not invent one for its cards.
`requester_ref` is unchanged on the local requester read but omitted from the
operator card. Approvals adds the ID, state, timestamps, and derived expiry.

`scope` is opaque data from the filer. An app may use its operation, connection,
and computer ids to offer a matching rule, but the scope is not proof of who is
asking. The verified facts are the daemon-stamped subject and requester described
above. Approvals itself creates no standing grant from either card.

The filed preview text passes unchanged through `preview_open`; its challenge is
supplied by the handler and must be sent with approval. Addresses in that text
appear only in the filing and `preview_open`, never in a pending card, settled
card, pending list, or requester read.

## Files and reproduction

For the local card, `filing.json` and `filing-reply.json` contain the request and
its response. `phone-list.json`, `phone-get.json`, and
`phone-get-preview-only.json` record the paired phone's pending reads;
`paired-desktop-get.json` and `local-desktop-get.json` record the two Desktop
routes before answering. `phone-preview-open.json` and `phone-answer.json`
record opening and approving with the challenge, and `requester-get.json`
records the resulting requester read.

The `single-recipient-*` files record the same local call with one address in
`To`. Its `Cc` and `Bcc` lines are present but empty (`Cc: ` and `Bcc: `, with the
space). They hold the filing, its reply, the phone and both Desktop gets, and the
opened preview.

For the call from a paired computer, `federated-filing.json` and
`federated-filing-reply.json` contain the filing and response.
`federated-phone-get.json`, `federated-paired-desktop-get.json`, and
`federated-local-desktop-get.json` record its pending reads, and
`federated-phone-preview-open.json` records its opened preview. Each route
sample includes its method, parameters, and reply. `SHA256SUMS` covers the
README, all filings, and all samples.

From the workspace root, regenerate or compare without writing:

```sh
cargo run -p cingulate-vectors --example generate_gmail_send_card_vectors --locked
cargo run -p cingulate-vectors --example generate_gmail_send_card_vectors --locked -- --check
```
