#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod common;
mod envelope;
mod error;
mod flow;
mod program_run;
mod program_text;
mod recovery_transfer;
mod secret_use;
mod set;
mod statement;
mod vault_access;

pub use common::{Coverage, Destination, Duration, Rule, Scope, Secret};
pub use envelope::{Device, Envelope};
pub use error::{EnvelopeError, SetError, SetProblem, StatementError};
#[doc(hidden)]
pub use flow::flow_identity_ok;
pub use flow::{Connection, Credential, FlowConnection, FlowCredential, FlowIdentity, FlowSecret};
pub use program_run::ProgramRun;
pub use recovery_transfer::{clean_computer_name, Party, RecoveryTransfer, RecoveryTransferAnswer};
pub use secret_use::{AgentSecret, LocalProgram, LocalUse, SshKey, Undoable};
pub use set::StatementSet;
pub use statement::{Body, Statement};
#[doc(hidden)]
pub use statement::{Relation, Retained};
pub use vault_access::{AccessChange, AccessGrant, Operation, Selector, VaultAccess};
