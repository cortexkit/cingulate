# Permissions given on a page

Each sample shows a module's calls after someone pressed a button, the replies,
and the next history page. All names, times and ids are invented.

- `plugin-on`: Cedar can use Maps. The entry includes words for translation and
  says the press was on the computer whose history this is.
- `server-added`: one press gave several permissions. The entry lists the first
  two and gives a count for the rest. The press was on a paired computer.
- `denial-here`: Alder cannot pin places on this computer. The press was on a
  phone, but the module did not identify which one.
- `denial-everywhere-without-by`: Alder cannot plan routes on any computer. The
  module did not know where the press came from, so the app has nothing to show
  for its place.
- `ends-with-holder`: the worker can read garden notes until it finishes. The
  entry says “Allowed”, not “Always allowed”.
- `calendar-swap`: one save gives access to one calendar and takes away access to another.
  The reports share the press id and the id of the row, and the history shows both changes.
  An entry about an ability has only counts, no names, so `pressed` says what happened.
- `more-choices`: the person keeps more calendars available than before.
- `read-and-write`: a Fonso that could only read with a plugin may change things again.
- `commands`: three commands in the terminal. The first took a permission away and the
  second gave it again, both without “Verify it's you”. Their entries have the kind
  `command`, because nobody knows who ran them. The third was verified and names a person.

An app that doesn't recognize `denial_given` can still show the entry's summary
and answer. For translation, use the whole entry's `words` when available and
understood; otherwise use the supplied English.

Run `cargo run --locked -p cingulate-vectors --example generate_history_given_vectors`
to rebuild the samples. Pass `-- --output DIRECTORY` to write elsewhere, or
`-- --check` to compare them without writing.
