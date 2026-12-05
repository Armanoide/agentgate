//! Build the `AppState` — every port wired from config; in-memory adapters
//! only when the `fake-backend` feature is explicitly built in.

use crate::api::AppState;
use crate::auth::RegisteredKey;
#[cfg(not(feature = "fake-backend"))]
use anyhow::Context;
use domain::config::GatewayConfig;
#[cfg(feature = "fake-backend")]
use memory::{
    MemoryApprovalStore, MemoryCredsProvider, MemoryGrantStore, MemoryLogStore, MemorySessionStore,
    MemorySignerClient, MemoryTargetExecutor, MemoryUserStore,
};
#[cfg(feature = "fake-backend")]
use std::sync::Arc;

/// Ports behind the `fake-backend` feature: in-memory adapters only when
/// explicitly built in.
#[cfg(feature = "fake-backend")]
pub(crate) fn wire(config: &GatewayConfig, keys: Vec<RegisteredKey>) -> anyhow::Result<AppState> {
    Ok(AppState {
        config: config.clone(),
        keys,
        creds: Arc::new(MemoryCredsProvider),
        targets: Arc::new(MemoryTargetExecutor),
        logs: Arc::new(MemoryLogStore::default()),
        grants: Arc::new(MemoryGrantStore::default()),
        requests: Arc::new(MemoryApprovalStore::default()),
        signer: Arc::new(MemorySignerClient),
        users: Arc::new(MemoryUserStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
    })
}

/// Real wiring, fail-closed: every adapter builds from config and a failure
/// names the stage, not a generic refusal.
#[cfg(not(feature = "fake-backend"))]
pub(crate) fn wire(config: &GatewayConfig, keys: Vec<RegisteredKey>) -> anyhow::Result<AppState> {
    let creds = crate::build_creds_provider(config).context("creds provider")?;
    let targets = crate::build_target_executor(config).context("target executor")?;
    let signer = crate::build_signer_client(config).context("signer client")?;
    let grants = db::build_grant_store(config).context("grant store")?;
    let requests = db::build_approval_store(config).context("approval store")?;
    let logs = db::build_log_store(config).context("log store")?;
    let users = db::build_user_store(config).context("user store")?;
    let sessions = db::build_session_store(config).context("session store")?;
    Ok(AppState {
        config: config.clone(),
        keys,
        creds: std::sync::Arc::from(creds),
        targets: std::sync::Arc::from(targets),
        logs: std::sync::Arc::from(logs),
        grants: std::sync::Arc::from(grants),
        requests: std::sync::Arc::from(requests),
        signer: std::sync::Arc::from(signer),
        users: std::sync::Arc::from(users),
        sessions: std::sync::Arc::from(sessions),
    })
}
