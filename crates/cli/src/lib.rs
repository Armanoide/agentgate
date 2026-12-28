//! `agentgate` — terminal front for the operator's round-2 answer: `approve`
//! and `deny` POST `/api/decision` with the request id — the gateway resolves the
//! scope, guards the pin and places the grant. The CLI never reads the stores;
//! fail-closed lives gateway-side in `application::decision`.

pub mod cli;

pub use cli::{Cli, Commands, PolicyAction, TargetAction};
