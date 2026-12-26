//! Reading the daemon's module list for the Permissions page.
use std::time::Duration;

use tokio::time::{sleep, timeout, timeout_at, Instant};

use super::{catalog_unavailable, PermissionsCatalog, PermissionsRuntime, PROVIDER_TIMEOUT};
use crate::{grant_revoke, Refusal};

/// While modules start, stop or update, the daemon's list can lack some of
/// them. That is usually over in a moment.
const COMPLETE_WAIT: Duration = Duration::from_secs(3);
const ASK_AGAIN: Duration = Duration::from_millis(250);

/// A module list and its place among all inventory reads.
pub(super) struct ModuleList {
    pub order: u64,
    pub catalog: PermissionsCatalog,
}

impl ModuleList {
    pub(super) async fn read(
        runtime: &dyn PermissionsRuntime,
        inventory: &grant_revoke::State,
    ) -> Result<Self, Refusal> {
        let order = inventory.inventory_order();
        let catalog = timeout(PROVIDER_TIMEOUT, runtime.catalog())
            .await
            .map_err(|_| catalog_unavailable())?
            .map_err(|_| catalog_unavailable())?;
        Ok(Self { order, catalog })
    }

    /// Whether the daemon said that modules are missing from the list. An older
    /// daemon says nothing about it.
    pub(super) fn incomplete(&self) -> bool {
        self.catalog.complete == Some(false)
    }

    /// Read the list for a page, and again for a short while if modules are
    /// missing from it. The result can still be incomplete.
    pub(super) async fn read_for_page(
        runtime: &dyn PermissionsRuntime,
        inventory: &grant_revoke::State,
    ) -> Result<Self, Refusal> {
        let mut list = Self::read(runtime, inventory).await?;
        let deadline = Instant::now() + COMPLETE_WAIT;
        while list.incomplete() && timeout_at(deadline, sleep(ASK_AGAIN)).await.is_ok() {
            // A failed read keeps the list that is already there.
            if let Ok(Ok(next)) = timeout_at(deadline, Self::read(runtime, inventory)).await {
                list = next;
            }
        }
        Ok(list)
    }
}
