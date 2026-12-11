# Permissions v1

Wire vectors for the `permissions/v1` provider capability and cingulate's
aggregator operations behind the apps' permissions page. The normative contract
is `docs/contracts/permissions-v1.md`. Contract-authored cases pin provider and
aggregator replies. The `served-*`, federated holder/list/revoke cases and
`list-all-holder-labels` are captured from Cingulate's real handler with fake
daemon catalogs and provider replies. `federated-precedence` is instead a
contract-authored provider decision table, not an aggregator RPC.

## Encoding

Same as `../danger-option-group-v1/`: each case is `<case>.json` (pretty, sorted
keys, one trailing newline), `<case>.jcs` (RFC 8785, no newline, the pinned form)
and `<case>.sha256` (lowercase hex SHA-256 of the `.jcs` bytes, no newline).
Strings are UTF-8 (federated labels include `·`); numbers are integers only.
`SHA256SUMS` covers every file except itself,
including this README; verify from this directory with
`shasum -a 256 -c SHA256SUMS`. `crates/cingulate-vectors/tests/pins.rs` pins its
SHA-256.

Regenerate or check from the workspace root:

```sh
cargo run -p cingulate-vectors --example generate_vectors --locked
cargo run -p cingulate-vectors --example generate_vectors --locked -- --check
```

`crates/cingulate-vectors/tests/contracts.rs` re-derives every `.jcs`
independently, checks every `.sha256`, recomputes each `version`, and checks the
contract's row invariants.

## Case fields

`tag` is `permissions-v1`; `method`, `route`, `request`, `reply` and `error` are
as in the danger corpus (`route` is test notation for the daemon's stamp, never a
request field). `now_ms` is the provider's or cingulate's clock when the
operation runs; it is not a wire field.

### Federated precedence table schema

`federated-precedence` has `tag` and `cases`, not RPC fields. Each case supplies
candidate rows for the same subject and a call whose pairing, peer class and
claim are authenticated daemon-stamped facts, never request-body identity.
The provider has already verified each row's base scope is live and its peer
fingerprint equals the call's stamped fingerprint; the table tests row expiry
and selector precedence, not base-scope verification.
Rows flatten holder fields and omit display labels and row ids. As on the wire,
absent `effect` means grant, absent `expires_at_ms` means no expiry, and absent
`claim` means no claim (not a JSON null). A row expires at `now_ms >= expires_at_ms`.
Unknown selectors match nothing. Only `exact_claim` rows carry a claim.
Names and worker attribution are display only; canonical identity uses the
fields named by the contract. All identifiers in the cases are invented.

The following JSON Schema (2020-12) describes the table's test notation. Claim
identifiers are assumed valid under the contract's token/module-id rules; this
is not an input-validation corpus.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["tag", "cases"],
  "additionalProperties": false,
  "properties": {
    "tag": {"const": "permissions-v1"},
    "cases": {
      "type": "array", "minItems": 1,
      "items": {
        "type": "object",
        "required": ["name", "rows", "call", "expected"],
        "additionalProperties": false,
        "properties": {
          "name": {"type": "string", "minLength": 1},
          "rows": {"type": "array", "items": {"$ref": "#/$defs/row"}},
          "call": {"$ref": "#/$defs/call"},
          "expected": {"enum": ["admit", "refuse", "none"]}
        }
      }
    }
  },
  "$defs": {
    "peerClass": {"enum": ["computer", "phone", "sim", "unknown"]},
    "name": {"type": "string", "minLength": 1, "maxLength": 80},
    "id": {"type": "string", "minLength": 1, "maxLength": 256},
    "hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "grantableClaim": {
      "oneOf": [
        {
          "type": "object", "required": ["kind", "agent_id"],
          "additionalProperties": false,
          "properties": {
            "kind": {"const": "agent"}, "agent_id": {"$ref": "#/$defs/id"},
            "agent_name": {"$ref": "#/$defs/name"}
          }
        },
        {
          "type": "object", "required": ["kind", "owner_module_id", "worker_ref"],
          "additionalProperties": false,
          "properties": {
            "kind": {"const": "worker"}, "owner_module_id": {"type": "string"},
            "worker_ref": {"$ref": "#/$defs/hash"},
            "on_behalf_of": {"$ref": "#/$defs/id"}, "agent_name": {"$ref": "#/$defs/name"}
          }
        },
        {
          "type": "object",
          "required": ["kind", "flow_id", "flow_version", "flow_install_id", "flow_code_hash"],
          "additionalProperties": false,
          "properties": {
            "kind": {"const": "flow"}, "flow_id": {"$ref": "#/$defs/id"},
            "flow_version": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
            "flow_install_id": {"$ref": "#/$defs/id"}, "flow_code_hash": {"$ref": "#/$defs/hash"},
            "flow_name": {"$ref": "#/$defs/name"}
          }
        }
      ]
    },
    "row": {
      "type": "object", "required": ["pairing_id", "peer_class", "selector"],
      "additionalProperties": false,
      "properties": {
        "pairing_id": {"type": "string", "minLength": 1}, "peer_class": {"$ref": "#/$defs/peerClass"},
        "selector": {"type": "string"}, "claim": {"$ref": "#/$defs/grantableClaim"},
        "effect": {"const": "deny"}, "expires_at_ms": {"type": "integer"}
      },
      "if": {"properties": {"selector": {"const": "exact_claim"}}},
      "then": {"required": ["claim"]},
      "else": {"not": {"required": ["claim"]}}
    },
    "call": {
      "type": "object", "required": ["pairing_id", "peer_class", "now_ms"],
      "additionalProperties": false,
      "properties": {
        "pairing_id": {"type": "string", "minLength": 1}, "peer_class": {"$ref": "#/$defs/peerClass"},
        "now_ms": {"type": "integer"},
        "claim": {
          "oneOf": [
            {"$ref": "#/$defs/grantableClaim"},
            {
              "type": "object", "required": ["kind", "agent_id"], "additionalProperties": false,
              "properties": {"kind": {"const": "run"}, "agent_id": {"$ref": "#/$defs/id"}}
            }
          ]
        }
      }
    }
  }
}
```

`crates/cingulate-vectors/tests/federated_precedence.rs` evaluates every case
with a test-only reference implementation of the contract's four steps. The
table includes specific-over-broad precedence, denial ties, claimed and
claimless calls, run exclusion, display-only names, pairing/class isolation,
expiry at the deadline and no standing answer.

## Scenario

Cerebellum holds five grants minted at 1000000 from answers to cards `el_1` to
`el_5`. Claustrum, an illustrative grant holder here, holds three more: two held
by an installed flow version and one under a holder kind this contract does not
define.

| id | holder | scope | expires |
|---|---|---|---|
| `grt_01` | agent `agent-alf` | `app` (TextEdit) | 30 minutes |
| `grt_02` | agent `agent-alf` | `whole_computer`, group `danger` | never |
| `grt_03` | agent `agent-alf` | `site` (github.com) | never |
| `grt_04` | agent `agent-alf` | `all_sites`, group `danger` | 30 minutes |
| `grt_05` | worker `scope:wkr-7f3a` of `agent-alf` | `app` (Preview) | 30 minutes |
| `grt_06` | flow `flow_web_index` v3, install `flowinst_9c41d2` (module `claustrum`) | `api_key`, `methods` `["GET"]` | while that version exists |
| `grt_07` | flow `flow_web_index` v4, install `flowinst_1b77e0` (module `claustrum`) | `site_login`, no `methods` | while that version exists |
| `grt_08` | unknown kind `schedule` (module `claustrum`) | `api_key` | not stated |

A flow row carries no top-level `agent_id`, no `holder.agent_id` and no
`expires_at_ms`: the grant lasts while that installed flow version exists, and a
new version of the same flow is a new holder. `grt_06` and `grt_07` are two
versions of one flow, so they are two holders. `methods` is present only on a
grant limited by method. `grt_08` is a holder kind from a later version of the
contract: a reader keeps it, never drops it and never shows it as operator-held.
All ids, flow names and labels in these rows are invented.

Provider cases (`permissions/v1` providers called by Cingulate):

| Case | What it pins |
|---|---|
| `provider-list` | `permissions.list` at 1060000: all eight rows, including both flow holders and the unknown holder kind. |
| `provider-list-grant-sources` | Four worker grants with `person`, `head_grant`, `head_policy` and `unknown` sources. The first three have exact grant times (1000000, 1020000, 1040000); the unknown-source grant has `granted_at_bound: "at_or_before"` and `granted_at_ms: 940000`, the earlier store-migration time, not its actual mint time. All ids are invented. |
| `provider-list-ends-with-holder` | Two worker-held grants with `ends_with_holder: true`, one with `expires_at_ms` and one without, plus an agent-held grant without the member. All ids and names are invented. |
| `provider-list-unknown-scope` | Two vault grants with `scope` tokens no other sample uses, `local_sudo` (agent-held, expiring) and `local_ssh_sign` (worker-held). A reader keeps both, shows their `scope_label` and offers revoke. All ids, names, hosts and the key fingerprint are invented. |
| `provider-list-project-holder` | An AFT `programs` grant for two programs, held by the project folder. Card `el_9` minted it; the row has no agent id or expiry. |
| `provider-list-project-holder-agent-filtered` | The same AFT list filtered to `agent-alf` contains no rows; the project grant is not held by that agent. |
| `provider-list-federated-deny` | One all-claims federated grant and the contract's exact-agent denial `grt_09` for the same pairing and Mail subject. |
| `provider-list-after-upgrade` | At 1120000 the TextEdit grant was upgraded to always by card `el_6`: same id `grt_01`, no `expires_at_ms`, new `granted_at_ms` and `card_ref`. |
| `provider-list-after-expiry` | At exactly 2800000 (the 30-minute expiry) the three expiring rows are gone. The flow and unknown-kind rows stay: neither carries an expiry. |
| `provider-revoke-revoked` | `permissions.revoke` of the site grant. |
| `provider-revoke-stopping` | Revoking the whole-computer grant while work runs under it: `revoked` with `stopping: true`. |
| `provider-revoke-not-found` | An id the provider never issued. |
| `provider-revoke-expired` | `grt_01` after its expiry: `not_found`, the same as unknown. |
| `provider-revoke-refused-agent` | A route that is neither `reserved:cingulate` nor `direct`: refused. |

Provider decision table:

| Case | What it pins |
|---|---|
| `federated-precedence` | Thirty independent row/call/expected-answer cases for standing grants and denials, using the schema above. |

Aggregator cases (cingulate, called by the phone through Callosum unless noted):

| Case | What it pins |
|---|---|
| `list-all-ok` | `permissions.list_all`: one module, `ok`, five rows. |
| `list-all-holder-labels` | Real-handler reply with exactly three rows: a module holder named from the catalog, an enrolled holder with a provider label, and a module holder whose catalog entry declares no name. |
| `served-list-all-project-holder` | The real handler relays AFT's project-held grant unchanged, including the project root and provider label. |
| `federated-holders` | Real-handler relay of six invented provider rows: exact agent, both worker label forms, flow, claimless and explicitly chosen all-claims. No local agent ids. |
| `federated-holders-agent-filtered` | Filtering for `Sage` includes none of the remote holders, even when their remote claim names `Sage`. |
| `federated-holders-named` | Remote agent, attributed-worker and flow names appear beside their ids in `holder.label`; names remain optional display-only fields in `holder.claim`. |
| `federated-provider-liveness-unavailable` | Provider refuses its whole list after an indeterminate base-scope check; Cingulate reports unreachable, with no partial grants. |
| `federated-revoke` | Revoke routes an opaque federated row id to its owning provider. |
| `list-all-unreachable` | `plexus` could not be read: named by status, no `grants`. |
| `list-all-unsupported` | `aft` declares the capability but does not serve `permissions.list`. |
| `list-all-unchanged` | `since_version` equal to `list-all-ok`'s version: `unchanged`, no `modules`. |
| `list-all-refused` | An agent's carrier route: refused. |
| `list-all-refused-no-operator-surface` | `reserved:callosum` without the operator-surface stamp (a paired Mac): refused. |
| `revoke-revoked` | Provider answered `revoked`. |
| `revoke-stopping` | Provider answered `revoked` with `stopping: true`. |
| `revoke-already-gone` | Provider answered `not_found` (here: `grt_01` after expiry). |
| `revoke-module-unreachable` | The named module could not be reached. |
| `revoke-refused-not-provider` | The named module does not provide `permissions/v1`. |
| `revoke-direct` | The local operator's `direct` route is admitted. |
| `revoke-refused-not-operator` | An agent's carrier route: refused by name. |
| `revoke-refused-no-operator-surface` | `reserved:callosum` without the operator-surface stamp: refused by name. |

The unreachable and unsupported cases use Plexus and AFT as illustrative
module ids for those statuses.
Claustrum likewise appears only as the provider holding the flow and
unknown-kind rows; it is not committed to serve `permissions/v1` here. The flow
rows appear only in the unfiltered `provider-list` read, never in one filtered by
`agent_id`.
Revoke carries no authority field and there is no code to mint: authority is the
route stamp, and ambiguous drops are resolved through Callosum's effects-v1
ledger, not by resending (see the contract).
