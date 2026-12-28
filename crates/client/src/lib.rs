//! Agent-facing wrapper: build the signed body, POST it to the gateway, print
//! the outcome. Thin glue only — classification, policy and redaction stay
//! gateway-side; this crate shares only the wire contract.

pub mod config;
mod error;
mod run;
mod signing;

pub use config::{
    now_ts, read_operator_token, resolve_client_config, resolve_gateway_config, ClientConfig,
};
pub use error::ClientError;
pub use run::{
    build_client, drop_ca_for_http, get_policy, load_key, post_command, post_decision, run, RunArgs,
};

// Re-exported so front-ends (mcp, cli) parse gateway answers without naming engine.
pub use domain::wire::{
    CommandResponse, DecisionKind, DecisionRequest, DecisionResponse, PolicyResponse,
};
