# Words in the history of answers

These are real `consent.history` replies with invented cards, permissions,
computers and names. Each history phrase has a place in a reply beside its
English. A permission that was removed and a “Don't allow” rule that was lifted
are still in English.

- `saved-answers.json`: earlier answers loaded in the format that Approvals
  stores, including vault access, secrets, settings changes and permissions.
- `permission-requests.json`: live permission requests and answers, then the
  history page; includes a reason that looks like it contains a name marker.
- `removed.json`, `lifted.json`, `deleted.json`: changes made from the apps.

Regenerate with `cargo run -p cingulate-vectors --locked --example
generate_answer_history_words_vectors`, or add `-- --check` to compare with the
published files. The generator checks the English and that every new history
code appears in a reply.
