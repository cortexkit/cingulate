# Words in the history of answers

These are real `consent.history` replies with invented cards, permissions,
computers and names. Each history phrase has a place in a reply beside its
English. A removal without filed words still shows only English.

- `saved-answers.json`: earlier answers loaded in the format that Approvals
  stores, including vault access, secrets, settings changes and permissions.
- `permission-requests.json`: live permission requests and answers, then the
  history page; includes a reason that looks like it contains a name marker.
- `warned.json`: a card with `warnings`. In the history they're the first rows of
  `facts`, with the label "Warning".
- `removed.json`, `lifted.json`, `deleted.json`: changes made from the apps.
- `reported.json`: a permission removed from the Permissions page and reports
  from a module, including a press that ended several permissions at once. The
  two newest entries have a title that is too long for one line: the English one is
  cut ("…", or "… · and 3 more"), and `words.summary` has the whole sentence.

Regenerate with `cargo run -p cingulate-vectors --locked --example
generate_answer_history_words_vectors`, or add `-- --check` to compare with the
published files. The generator checks the English and that every new history
code appears in a reply.
