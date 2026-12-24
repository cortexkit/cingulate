# Modules missing from the Permissions page, v1 (0.76.0)

What `permissions.list_all` answers while the daemon says that its module list
isn't complete. The real Approvals handler runs against a fake daemon with
Browser and Computer Use (`cerebellum`) and Service Connections (`plexus`). All
names and IDs are invented. See
[permissions/v1](../../docs/contracts/permissions-v1.md#when-modules-are-missing-from-the-list-0760).

`cases.json` has one case for each of three routes (a paired phone, a paired
desktop and the local Desktop) and each of two starts:

| Case | Modules in the list at first |
| --- | --- |
| `one-module-…` | only `cerebellum` |
| `no-module-…` | none, so the page is empty |

Each case is four requests, one after the other. `catalog` is what the daemon
answers at that moment.

| Step | What it shows |
| --- | --- |
| `missing` | The reader declares `permissions-catalog-state`. After asking again for three seconds, the reply has the modules that are there and `catalog_incomplete: true`. |
| `missing-unchanged` | The same request with that `version`: `unchanged`, still with `catalog_incomplete: true`. |
| `missing-without-the-feature` | A reader without the feature gets the same `version` and `modules`, and no hint. |
| `complete` | The daemon's list is complete: both modules, and no `catalog_incomplete`. |

`SHA256SUMS` has the checksums of this README and of `cases.json`.

Regenerate from the repository root:

```sh
cargo run -q -p cingulate-vectors --example generate_permissions_catalog_state_vectors --locked
```

Append `-- --check` to compare with the committed files without writing.
