//! Use-cases and ports — the hexagonal core between the transports (gateway,
//! CLI) and the adapters (stores, memory). Pure orchestration over the ports:
//! no HTTP types, no store implementations.

pub mod command;
pub mod console;
pub mod decision;
pub mod decisions;
pub mod ports;

use domain::config::HostConfig;

/// The pinned host key for `target_host` ("host" or "host:port"). None when
/// the host is absent from config — the caller refuses, since the signer
/// binds its signature to the pinned key.
pub fn pinned_host_key<'a>(hosts: &'a [HostConfig], target_host: &str) -> Option<&'a str> {
    hosts
        .iter()
        .find(|h| h.host == target_host)
        .map(|h| h.host_key.as_str())
}
