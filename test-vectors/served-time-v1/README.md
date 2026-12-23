# The computer's time on cards (0.72.0)

Cards recorded from the real consent handler while its clock moves between
calls. Apps that declare `served-time` in `clientFeatures` get `servedAtMs`,
the computer's wall clock in milliseconds when the reply or watch item was
built. Cingulate declares `served-time/v1` in `capabilities.provides`. The
rules are in [The computer's time (0.72.0)](../../docs/contracts/consent-phone-v2.md#the-computers-time-0720).

- `phone-consent.json` — a `consent` card on a phone: `file`, `list` and `get` with `served-time`, `watch_item` (a `consent.watch_pending` `changed` item), `get_without_feature`, the filing module's `requester_get` and `requester_await` (the latter two even declare `served-time` and still get no `servedAtMs`), and `answer`, `already_answered` and `conflict`.
- `phone-tool-permission.json` — the same for a `tool_permission` card, except there is no `already_answered` key because answering a settled permission ask again returns `conflict`.
- `README.md` — this description.
- `SHA256SUMS` — SHA-256 digests of the two JSON files and `README.md`, in the format `sha256sum` reads.

Every step except `watch_item` is `{route, method, params, reply}` where `reply` is the full reply envelope (`{"result": …}`); `watch_item` is one stream item from `consent.watch_pending` opened with `clientFeatures: ["served-time"]`. On the `consent` card `expiresAtMs` is `610000` and `servedAtMs` rises with the clock from `10000` at filing to `15000` (`list`), `20000` (`get`), `22000` (`get_without_feature`, which omits it), `30000` (`answer`), `35000` (`already_answered`) and `40000` (`conflict`), so an app counts down `expiresAtMs - servedAtMs` on a steady clock rather than trusting its own wall clock. Both files are otherwise free of `servedAtMs` wherever `served-time` was not declared.

All names, paths and ids are invented. To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_served_time_vectors --locked
```

Append `-- --check` to compare without writing.
