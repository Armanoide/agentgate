//! One scope to approve/deny: the exact request identity keyed by the store,
//! or the short id the gateway handed the operator.

use engine::ports::ApprovalStore;

use crate::error::ApproveError;

/// Identity of the scope to approve — keyed by the store. The request's own
/// id comes from the re-read request, never from the caller's arguments.
pub struct ApproveArgs {
    pub agent: String,
    pub family: String,
    pub host: String,
}

/// One scope to deny: the request identity plus the motif for the journal.
pub struct DenyArgs {
    pub agent: String,
    pub family: String,
    pub host: String,
    pub reason: String,
}

/// Resolve the positional targets of approve/deny: one argument is a request
/// id looked up in the mapping, three are the legacy exact scope. Anything
/// else is a usage error — clap enforces 1..=3, this is the honest backstop.
pub async fn resolve_scope(
    approvals: &dyn ApprovalStore,
    cmd: &str,
    targets: &[String],
) -> Result<(Option<String>, String, String, String), ApproveError> {
    match targets.len() {
        1 => {
            let id = targets[0].clone();
            match approvals
                .mapping_get(&id)
                .await
                .map_err(ApproveError::Store)?
            {
                Some((agent, family, host)) => Ok((Some(id), agent, family, host)),
                None => Err(ApproveError::Refused(
                    "unknown request id — no open request",
                )),
            }
        }
        3 => Ok((
            None,
            targets[0].clone(),
            targets[1].clone(),
            targets[2].clone(),
        )),
        _ => Err(ApproveError::Usage(format!(
            "usage: agentgate {cmd} <request-id> | <agent> <family> <host>"
        ))),
    }
}
