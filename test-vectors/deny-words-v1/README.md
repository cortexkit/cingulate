# Words of a saved "Don't allow", v1

These are samples of [`deny_words`](../../docs/contracts/deny-payload-v1.md#words-for-translation),
one way for a reader to show the sentence of a saved refusal in the person's
language. The names, IDs, key and permissions are for examples only.

In `vectors.json`, `names` is the input name table for all cases. For each case:

- `signed_utf8` is the UTF-8 of a signed `fleet-deny/v1` container. The top-level
  `computer`, `public_key` (base64) and `fleet` are its test trust inputs. The
  signing time is also the time of verification (`now_ms`).
- `payload_utf8` is the exact detached payload from that container, repeated as
  a JSON string so readers can see it without decoding the container.
- `line` is the original English and `phrase` is the structured sentence for
  its only row. Examples cover all eight codes, all holder and destination
  choices, and cases that do and don't name the built-in browser.

`SHA256SUMS` records the SHA-256 of this README and `vectors.json`.

```sh
cargo run -q -p cingulate-vectors --example generate_deny_words_vectors --locked
```

Append `-- --check` to compare without writing. Use `-- --list` to print the
canonical `causes-cingulate-grant.json` from its Rust definitions.
