//! Module exports only — no router assembly here (see http_server.rs).

pub(crate) mod command;
pub(crate) mod console;
pub(crate) mod decision;
pub(crate) mod policy;
pub(crate) mod shared;
pub(crate) mod status;

pub use shared::AppState;
