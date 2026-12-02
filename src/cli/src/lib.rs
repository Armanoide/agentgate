//! `agentgate` — the terminal fallback for an open request (the `approve` and
//! `deny` subcommands of the single binary): approve it (grant + `approved`
//! decision) or deny it (`denied` decision). Fail-closed: no open request
//! for the scope, nothing happens, nothing journaled.

pub mod approve;
pub mod args;
pub mod cli;
pub mod config;
pub mod deny;
pub mod error;
mod guard;

pub use approve::run_approve;
pub use args::{resolve_scope, ApproveArgs, DenyArgs};
pub use cli::{Cli, Commands};
pub use config::load_config;
pub use deny::run_deny;
pub use error::ApproveError;
