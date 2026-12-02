//! Build the `AppState` — every port wired from config; fakes only when the
//! `fake-backend` feature is explicitly built in.

use crate::api::AppState;
use crate::auth::RegisteredKey;
#[cfg(not(feature = "fake-backend"))]
use anyhow::Context;
use engine::config::GatewayConfig;
#[cfg(feature = "fake-backend")]
use fakes::{
    FakeApprovalStore, FakeCredsProvider, FakeGrantStore, FakeLogStore, FakeSignerClient,
    FakeTargetExecutor,
};
#[cfg(feature = "fake-backend")]
use std::sync::Arc;

/// Ports behind the `fake-backend` feature: fakes only when explicitly built in.
#[cfg(feature = "fake-backend")]
pub(crate) fn wire(config: &GatewayConfig, keys: Vec<RegisteredKey>) -> anyhow::Result<AppState> {
    Ok(AppState {
        config: config.clone(),
        keys,
        creds: Arc::new(FakeCredsProvider),
        targets: Arc::new(FakeTargetExecutor),
        logs: Arc::new(FakeLogStore::default()),
        grants: Arc::new(FakeGrantStore::default()),
        requests: Arc::new(FakeApprovalStore::default()),
        signer: Arc::new(FakeSignerClient),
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
    Ok(AppState {
        config: config.clone(),
        keys,
        creds: std::sync::Arc::from(creds),
        targets: std::sync::Arc::from(targets),
        logs: std::sync::Arc::from(logs),
        grants: std::sync::Arc::from(grants),
        requests: std::sync::Arc::from(requests),
        signer: std::sync::Arc::from(signer),
    })
}
