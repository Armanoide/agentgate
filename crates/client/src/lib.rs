//! Agent-facing wrapper: build the signed body, POST it to the gateway, print
//! the outcome. Thin glue only — classification, policy and redaction stay
//! gateway-side; this crate shares only the wire contract.

mod error;
mod run;
mod signing;

pub use error::ClientError;
pub use run::{build_client, drop_ca_for_http, load_key, post_command, run, RunArgs};

// Re-exported so front-ends (mcp) parse gateway answers without naming engine.
pub use engine::wire::CommandResponse;
