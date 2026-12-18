# Apple Mail send card served samples

These are real handler responses to the exact `filing.json` bytes, filed by a
daemon-stamped `reserved:cerebellum` scope for a head agent, not a worker.
The principal represents
Browser and Computer Use. The scope carries the invented `agent-alf`; the
fixture resolver names it `ALF`. All agents, addresses, devices, timestamps,
and content here are invented. The filing's `fixture-alfonso` is literal text,
not an identity assertion. The scratch store, clock, device IDs and preview
challenge are fixed as in `transient-preview-once-v1`; sample challenges must
not be used in production.

## Filing versus served pending card

The phone and Desktop cards use camelCase for multiword fields. Their values
are projections of the following filing fields, not rewritten prose:

| Field | What Approvals serves |
| --- | --- |
| Requester | No requester label is filed. The route supplies `requesterLabel: "reserved:cerebellum"` and Approvals adds `requesterName: "Browser and Computer Use"`. |
| Alfonso subject | No subject is filed. The verified scope and resolver supply `subject.agentId` and `headAgentId` as `agent-alf` and `subject.label` as `ALF`. Neither is derived from the prose. |
| `title` | Unchanged: `Send email for fixture-alfonso with Apple Mail`. |
| `prompt` | Unchanged: `Allow fixture-alfonso to send this email with Apple Mail?` |
| Option labels | Unchanged: `Send` and `Don't send`; option IDs and effects also pass through unchanged. |
| `once` | The grant's `once: true` is served on the pending card when `transient-preview-once` is declared; it is omitted for the preview-only reader and after settlement. |
| Preview label | `Email` passes unchanged into `transientPreview.label` and `preview_open.label`. The pending marker reports 126 UTF-8 bytes and, with the once feature, `complete: true`; the preview-only reader does not receive `complete`. The text is served by `preview_open`, not by the card. |
| Preview digest | No digest is filed or exposed on the phone card. The requester read after answering has `preview_digest: b2119dc57d406880728dc188d6e0217ddc93049e95c65f19193e6f424e0f0405`, SHA-256 over RFC 8785 canonical JSON of the filed label and text. |

`kind`, `default`, `on_expiry`, `expires_in_ms` (30000), `late_execution`,
`material_damage`, `urgency`, `scope`, and `target` pass through unchanged in
value. `requester_ref` is unchanged on the requester read but omitted from the
operator card. Approvals adds the ID, state, timestamps, empty facts, and the
derived expiry. The filed preview text passes unchanged through `preview_open`;
its challenge is supplied by the handler and must be sent with approval.

## Files and reproduction

`filing.json` and `filing-reply.json` contain the request and its response.
`phone-list.json`, `phone-get.json`, and `phone-get-preview-only.json` record
the paired phone's pending reads; `paired-desktop-get.json` and
`local-desktop-get.json` record the two Desktop routes before answering.
`phone-preview-open.json` and `phone-answer.json` record opening and approving
with the challenge, and `requester-get.json` records the resulting requester
read. Each route sample includes its method, parameters, and reply.
`SHA256SUMS` covers the README, filing, and all samples.

From the workspace root, regenerate or compare without writing:

```sh
cargo run -p cingulate-vectors --example generate_apple_mail_send_card_vectors --locked
cargo run -p cingulate-vectors --example generate_apple_mail_send_card_vectors --locked -- --check
```
