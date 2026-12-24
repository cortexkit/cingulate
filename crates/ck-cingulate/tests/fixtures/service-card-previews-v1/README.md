# Recorded card requests with the arguments of a call

The parameters of `consent.request` as the module that runs plugins' services really sends them,
from its own recorded samples. `tests/module/service_previews.rs` files each one:

- `short`: two short lines, everything is shown.
- `unseen-characters`: characters that nobody can see are written as codes.
- `withheld-word`: one word that looks like a credential is left out, so the text isn't complete.
- `reviewed-connection`: the same short text as an ordinary preview, which may be stored.
