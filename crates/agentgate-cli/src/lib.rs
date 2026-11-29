//! `agentgate-cli` — the terminal fallback: approve an open request by placing
//! the grant and journaling the `approved` decision. Fail-closed: no open
//! request for the scope, no grant, nothing journaled.

use agentgate_core::config::GatewayConfig;
use agentgate_core::error::CoreError;
use agentgate_core::grant::DEFAULT_GRANT_TTL;
use agentgate_core::model::Grant;
use agentgate_core::model::{DecisionOutcome, DecisionRecord};
use agentgate_core::ports::{ApprovalStore, GrantStore, LogStore};
use std::time::SystemTime;

/// One scope to approve: the exact request identity keyed by the store.
pub struct ApproveArgs {
    pub agent: String,
    pub family: String,
    pub host: String,
}

#[derive(Debug)]
pub enum ApproveError {
    /// No open request — refuse, never place a grant for a scope never asked.
    Refused(&'static str),
    /// Backend failure — the CLI reports honestly. A grant may already be
    /// placed when the decision journal failed; the caller must not hide it.
    Store(CoreError),
    /// Bad config or arguments — the CLI refuses to run.
    Usage(String),
}

impl ApproveError {
    pub fn exit_code(&self) -> u8 {
        match self {
            ApproveError::Refused(_) => 6,
            ApproveError::Usage(_) => 2,
            ApproveError::Store(_) => 9,
        }
    }

    pub fn message(&self) -> String {
        match self {
            ApproveError::Refused(reason) => reason.to_string(),
            ApproveError::Usage(reason) => reason.clone(),
            ApproveError::Store(e) => format!("approve backend error: {e}"),
        }
    }
}

/// Parse the trailing argv after `approve`: `<agent> <family> <host>`.
pub fn parse_approve_args(args: &[String]) -> Result<ApproveArgs, String> {
    if args.len() != 3 {
        return Err("usage: agentgate-cli <config> approve <agent> <family> <host>".into());
    }
    Ok(ApproveArgs {
        agent: args[0].clone(),
        family: args[1].clone(),
        host: args[2].clone(),
    })
}

/// The full approve flow. The request is re-validated just before the grant
/// goes in — the TTL race window is tiny, the hook stays fail-closed.
pub async fn run_approve(
    approvals: &dyn ApprovalStore,
    grants: &dyn GrantStore,
    logs: &dyn LogStore,
    args: &ApproveArgs,
) -> Result<(), ApproveError> {
    let Some(request) = approvals
        .get(&args.agent, &args.family, &args.host)
        .await
        .map_err(ApproveError::Store)?
    else {
        return Err(ApproveError::Refused(
            "no open request for (agent, family, host)",
        ));
    };

    grants
        .put(
            &Grant {
                agent: args.agent.clone(),
                family: args.family.clone(),
                target_host: args.host.clone(),
            },
            DEFAULT_GRANT_TTL,
        )
        .await
        .map_err(ApproveError::Store)?;

    logs.append_decision(&DecisionRecord {
        ts: SystemTime::now(),
        agent: args.agent.clone(),
        target_host: args.host.clone(),
        family: args.family.clone(),
        level: request.level,
        outcome: DecisionOutcome::Approved,
        decided_by: "norbert".to_string(),
        reason: None,
        grant_ttl: Some(DEFAULT_GRANT_TTL),
    })
    .await
    .map_err(ApproveError::Store)?;

    // Approved — close the ask so a re-run cannot approve twice. A failure
    // here leaves the request open: the caller reports it honestly.
    approvals
        .delete(&args.agent, &args.family, &args.host)
        .await
        .map_err(ApproveError::Store)?;
    Ok(())
}

/// Load the TOML config — usage errors (missing file, bad parse).
pub fn load_config(path: &str) -> Result<GatewayConfig, ApproveError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ApproveError::Usage(format!("config file {path}: {e}")))?;
    GatewayConfig::from_toml(&text)
        .map_err(|e| ApproveError::Usage(format!("config file {path}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentgate_core::model::Level;
    use agentgate_fakes::{FakeApprovalStore, FakeGrantStore, FakeLogStore};
    use std::time::Duration;

    fn args() -> ApproveArgs {
        ApproveArgs {
            agent: "opencode".into(),
            family: "docker restart".into(),
            host: "node1".into(),
        }
    }

    #[test]
    fn parse_rejects_wrong_arity_and_text() {
        assert!(parse_approve_args(&[] as &[String]).is_err());
        assert!(parse_approve_args(&["opencode".into()]).is_err());
        assert!(parse_approve_args(&["a".into(), "f".into()]).is_err());
        assert!(parse_approve_args(&["a".into(), "f".into(), "h".into(), "x".into()]).is_err());
        let parsed =
            parse_approve_args(&["opencode".into(), "docker restart".into(), "node1".into()])
                .unwrap();
        assert_eq!(parsed.agent, "opencode");
        assert_eq!(parsed.family, "docker restart");
        assert_eq!(parsed.host, "node1");
    }

    #[tokio::test]
    async fn approve_refuses_without_open_request_and_places_nothing() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();

        let err = run_approve(&approvals, &grants, &logs, &args())
            .await
            .expect_err("no request — refuse");

        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert_eq!(err.message(), "no open request for (agent, family, host)");
        assert_eq!(
            grants
                .check("opencode", "docker restart", "node1")
                .await
                .unwrap(),
            None,
            "no grant without a request"
        );
        assert!(logs.decisions().is_empty(), "no decision without a request");
    }

    #[tokio::test]
    async fn approve_places_grant_and_journals_approved_by_norbert() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        let request = agentgate_core::model::ApprovalRequest {
            agent: "opencode".into(),
            target_host: "node1".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
        };
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        run_approve(&approvals, &grants, &logs, &args())
            .await
            .expect("approve");

        let ttl = grants
            .check("opencode", "docker restart", "node1")
            .await
            .unwrap()
            .expect("grant placed");
        assert!(
            ttl > Duration::from_secs(2 * 60 * 60 - 10) && ttl <= DEFAULT_GRANT_TTL,
            "grant placed with the 2 h TTL (remaining {ttl:?})"
        );

        let decisions = logs.decisions();
        assert_eq!(decisions.len(), 1, "one decision row");
        assert_eq!(decisions[0].outcome, DecisionOutcome::Approved);
        assert_eq!(decisions[0].decided_by, "norbert");
        assert_eq!(decisions[0].level, Level::L3);
        assert_eq!(decisions[0].family, "docker restart");
        assert_eq!(decisions[0].target_host, "node1");
        assert_eq!(decisions[0].agent, "opencode");
        assert_eq!(decisions[0].grant_ttl, Some(DEFAULT_GRANT_TTL));
        assert_eq!(decisions[0].reason, None);
    }

    #[tokio::test]
    async fn approve_with_failing_log_store_still_reports_honestly() {
        use agentgate_core::ports::LogStore;
        use async_trait::async_trait;

        struct FailingLogStore;

        #[async_trait]
        impl LogStore for FailingLogStore {
            async fn append_command(
                &self,
                _record: &agentgate_core::model::CommandRecord,
            ) -> Result<(), CoreError> {
                Ok(())
            }
            async fn append_decision(&self, _record: &DecisionRecord) -> Result<(), CoreError> {
                Err(CoreError::LogStore("postgres down".into()))
            }
            async fn search(
                &self,
                _filter: &agentgate_core::model::LogFilter,
            ) -> Result<Vec<agentgate_core::model::CommandRecord>, CoreError> {
                Ok(vec![])
            }
        }

        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let failing = FailingLogStore;
        let request = agentgate_core::model::ApprovalRequest {
            agent: "opencode".into(),
            target_host: "node1".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
        };
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        let err = run_approve(&approvals, &grants, &failing, &args())
            .await
            .expect_err("decision journal fails — report it");

        // the grant IS placed — the operator must not be told "success"
        assert!(matches!(err, ApproveError::Store(_)));
        assert_eq!(err.exit_code(), 9);
        assert!(
            grants
                .check("opencode", "docker restart", "node1")
                .await
                .unwrap()
                .is_some(),
            "grant was placed before the decision failed"
        );
    }

    #[tokio::test]
    async fn approve_for_other_host_refuses_with_open_request() {
        let approvals = FakeApprovalStore::default();
        let grants = FakeGrantStore::default();
        let logs = FakeLogStore::default();
        let request = agentgate_core::model::ApprovalRequest {
            agent: "opencode".into(),
            target_host: "node1".into(),
            family: "docker restart".into(),
            level: Level::L3,
            command_raw: "docker restart nginx".into(),
        };
        approvals
            .create(&request, Duration::from_secs(300))
            .await
            .expect("create");

        // same agent+family, other host — the request does not match
        let orphan = ApproveArgs {
            agent: "opencode".into(),
            family: "docker restart".into(),
            host: "node2".into(),
        };
        let err = run_approve(&approvals, &grants, &logs, &orphan)
            .await
            .expect_err("other host — refuse");
        assert!(matches!(err, ApproveError::Refused(_)));
        assert_eq!(err.exit_code(), 6);
        assert!(logs.decisions().is_empty());
    }
}
