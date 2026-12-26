# A card for a saved key that waits for a day

Recorded by the vault from its own handlers; `cases.json` is unchanged and has the checksum
in `SHA256SUMS`. A card for the API key of a worker waits for 24 hours. The three cases are
a yes for "Once" and one for "For a day", both five hours after the card, and a yes for
"Once" in the last millisecond before the end.

`tests/secrets/secret_card_day.rs` files and answers them with the times of the file. The
end of the card is `request_expires_at_ms` in the statement, and the permission starts with
the yes. Names, ids and keys are invented.
