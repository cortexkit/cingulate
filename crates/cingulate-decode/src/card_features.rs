//! What an app has to know so that a person can allow a card there.
use crate::{ConfigPlan, ConsentRequest, Refusal};

/// Names that apps send in `clientFeatures`.
pub const CONFIG_PLAN: &str = "config-plan";
pub const CONFIG_PLAN_FILES: &str = "config-plan-files";
pub const FLOW_ENTRY_STATEMENTS: &str = "flow-install-entry-statements";
pub const FLOW_INSTALL_FLEET_STATEMENTS: &str = "flow-install-fleet-statements";
pub const FLOW_INSTALL_GRANTS: &str = "flow-install-grants";
pub const SANDBOX_ESCAPE: &str = "sandbox-escape-approval";
pub const SECRET_HOUR: &str = "secret-hour";
pub const SECRET_PROGRAM_INPUT: &str = "secret-program-input";
pub const SECRET_SIGN_IN: &str = "secret-sign-in";
pub const SECRET_USE: &str = "secret-use-approval";
pub const SECRET_USE_ENVELOPE: &str = "secret-use-envelope";
pub const VAULT_RECOVERY_PASSKEY: &str = "vault-recovery-passkey";

impl ConsentRequest {
    /// The features without which an app doesn't get a card about a command, a saved
    /// secret or the settings, or can only decline it. `None` for every other card:
    /// its notice goes to the computer first in any case.
    pub fn features_to_allow(&self) -> Result<Option<Vec<&'static str>>, Refusal> {
        let mut needed = Vec::new();
        let mut need = |feature, needs: bool| {
            if needs {
                needed.push(feature);
            }
        };
        if self.sandbox_escape.is_some() {
            need(SANDBOX_ESCAPE, true);
        } else if let Some(plan) = &self.config_plan {
            need(CONFIG_PLAN, true);
            need(CONFIG_PLAN_FILES, ConfigPlan::requires_files_feature(plan));
        } else if self.vault_recovery_passkey.is_some() {
            need(VAULT_RECOVERY_PASSKEY, true);
        } else if self.is_secret_card() {
            need(SECRET_USE, true);
            if let Some(body) = &self.secret_use {
                need(SECRET_USE_ENVELOPE, body.fleet_member_id()?.is_some());
                need(SECRET_SIGN_IN, self.covers_signing_in()?);
                need(SECRET_HOUR, self.offers_local_hour()?);
                need(SECRET_PROGRAM_INPUT, self.offers_program_input()?);
            }
            if let Some(body) = self.retained_flow_install_secrets()? {
                need(FLOW_ENTRY_STATEMENTS, body.requires_entry_statements);
                need(
                    FLOW_INSTALL_FLEET_STATEMENTS,
                    body.requires_fleet_statements,
                );
                need(FLOW_INSTALL_GRANTS, !body.grants.is_empty());
            }
        } else {
            return Ok(None);
        }
        Ok(Some(needed))
    }
}
