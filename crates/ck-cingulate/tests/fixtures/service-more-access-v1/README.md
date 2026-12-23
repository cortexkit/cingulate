# Recorded card requests about a missing permission

Requests as the module that runs plugins' services really sends them, byte for byte from its
own recorded samples. `tests/module/sign_in.rs` files them in these orders:

- `card-filed`, `card-signed-in-without`, `card-extended`, `card-closed-access-added`: the first
  filing, the change after a sign-in without the permission, the change when another agent needs
  one more, and the closing.
- `card-hidden-tool-filed`, `-not-ticked`, `-extended`, `-one-left`: the same for a tool that the
  service leaves out of its list until the sign-in allows it.
- `card-hidden-tool-and-permission`: a first filing for both kinds at once.
