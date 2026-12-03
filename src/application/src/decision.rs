//! The `/api/decision` flow — resolve the id to its scope, guard the pin,
//! run approve/deny. Transport-free: the gateway handler maps the outcome to
//! an envelope. Clients never touch the stores; this is the guarded path.

use crate::decisions::{run_approve, run_deny, ApproveArgs, ApproveError, DenyArgs};
use crate::ports::{ApprovalStore, GrantStore, LogStore};
use domain::config::GatewayConfig;
use domain::model::ExitCode;
use domain::wire::{DecisionKind, DecisionRequest};
use std::time::Duration;

/// Wire code for a backend store failure — the front exits 9 and warns that
/// nothing was reliably placed (a grant may be live); distinct from a refusal (6).
const STORE_FAILURE_CODE: i32 = 9;

/// The ports the decision flow runs on — borrowed from the composition root.
pub struct DecisionDeps<'a> {
    pub requests: &'a dyn ApprovalStore,
    pub grants: &'a dyn GrantStore,
    pub logs: &'a dyn LogStore,
    pub config: &'a GatewayConfig,
}

/// The decision outcome the HTTP handler maps to an envelope (all HTTP 200).
pub enum DecisionOutcome {
    /// Grant placed, request closed.
    Granted,
    /// Denial journaled — `raison` is the operator's reason.
    Denied { raison: Option<String> },
    /// The open request was stale — expired or invalidated by a host-key change.
    Expired { raison: String },
    /// Refused — `code` is 6 for a policy refusal, 9 when a store failed.
    Refused { raison: String, code: i32 },
}

/// Resolve the id, re-guard the open request and its pin, run approve or deny.
pub async fn execute(deps: &DecisionDeps<'_>, req: &DecisionRequest) -> DecisionOutcome {
    // The operator identity is mandatory before any store touch — a decision
    // with no name to journal is not a decision.
    if req.decided_by.trim().is_empty() {
        return refused("missing operator identity");
    }

    // Resolve the id to its scope — an unknown or dead id resolves to nothing.
    let (agent, family, host) = match deps.requests.mapping_get(&req.id).await {
        Ok(Some(scope)) => scope,
        Ok(None) => return refused("unknown request id — no open request"),
        Err(e) => {
            return DecisionOutcome::Refused {
                raison: e.to_string(),
                code: STORE_FAILURE_CODE,
            }
        }
    };

    // Re-read the open request — its id must still be the one answered, so a
    // lingering mapping to a re-opened scope cannot decide the new request;
    // expiry and the host pin are judged by the guard inside run_approve/deny.
    match deps.requests.get(&agent, &family, &host).await {
        Ok(Some((request, _))) => {
            if request.id.as_deref() != Some(req.id.as_str()) {
                return refused("request id no longer open — resubmit");
            }
        }
        Ok(None) => return refused("no open request"),
        Err(e) => {
            return DecisionOutcome::Refused {
                raison: e.to_string(),
                code: STORE_FAILURE_CODE,
            }
        }
    }

    let current_pin = crate::pinned_host_key(&deps.config.hosts, &host).unwrap_or("");
    if current_pin.is_empty() {
        return DecisionOutcome::Refused {
            raison: format!("host {host} not pinned in config — refusing"),
            code: ExitCode::Refused.code(),
        };
    }

    match req.decision {
        DecisionKind::Approve => {
            let args = ApproveArgs {
                agent,
                family,
                host,
            };
            match run_approve(
                deps.requests,
                deps.grants,
                deps.logs,
                &args,
                current_pin,
                &req.decided_by,
                Duration::from_secs(deps.config.grant_ttl_secs),
            )
            .await
            {
                Ok(()) => DecisionOutcome::Granted,
                Err(error) => failure(error),
            }
        }
        DecisionKind::Deny => {
            // fail-closed: a denial without a real reason is not a decision — the
            // gate holds whether the reason is absent or blank, same message either way
            let reason = match req.reason.as_deref() {
                Some(r) if !r.trim().is_empty() => r.to_string(),
                _ => return refused("deny requires a reason"),
            };
            let args = DenyArgs {
                agent,
                family,
                host,
                reason,
            };
            match run_deny(
                deps.requests,
                deps.logs,
                &args,
                current_pin,
                &req.decided_by,
            )
            .await
            {
                // the envelope carries the reason, not run_deny's echo line
                Ok(()) => DecisionOutcome::Denied {
                    raison: req.reason.clone(),
                },
                Err(error) => failure(error),
            }
        }
    }
}

fn refused(raison: &str) -> DecisionOutcome {
    DecisionOutcome::Refused {
        raison: raison.to_string(),
        code: ExitCode::Refused.code(),
    }
}

/// Honest mapping of the approve/deny error to a statut — classified by variant,
/// never by message text: stale → "expired", refusal → "refused", a backend
/// store failure → "refused" + code 9 (nothing was reliably placed).
fn failure(error: ApproveError) -> DecisionOutcome {
    match &error {
        ApproveError::Expired(_) => DecisionOutcome::Expired {
            raison: error.message(),
        },
        ApproveError::Refused(_) => DecisionOutcome::Refused {
            raison: error.message(),
            code: ExitCode::Refused.code(),
        },
        ApproveError::Store(_) => DecisionOutcome::Refused {
            raison: error.message(),
            code: STORE_FAILURE_CODE,
        },
    }
}
