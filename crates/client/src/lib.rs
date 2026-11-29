//! Agent-facing wrapper: build the signed body, POST it to the gateway, print
//! the outcome. Thin glue only — classification, policy and redaction stay
//! gateway-side; this crate shares only the wire contract.

mod error;
mod run;
mod signing;

pub use error::ClientError;
pub use run::{run, RunArgs};
