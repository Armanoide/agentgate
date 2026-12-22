use rmcp::model::{CallToolResponse, CallToolResult, ContentBlock, ElicitationAction, ErrorData};

/// The fail-closed motif for an answer that is not an explicit approve — an
/// explicit "deny" reads as a human denial; decline, cancel and anything
/// unreadable each get their own honest reason.
pub(super) fn deny_reason(action: ElicitationAction, decision: Option<&str>) -> &'static str {
    match decision {
        Some("deny") => "denied in approval dialog",
        _ => match action {
            ElicitationAction::Decline => "declined in approval dialog",
            ElicitationAction::Cancel => "cancelled in approval dialog",
            _ => "no readable decision — denied",
        },
    }
}

/// The terminal statuts both rounds share — `pending` belongs to the caller:
/// round 1 elicits, round 2 must never see it.
pub(super) fn final_result(
    envelope: &client::CommandResponse,
) -> Result<CallToolResponse, ErrorData> {
    match envelope.statut.as_str() {
        "executed" => {
            Ok(CallToolResult::success(vec![ContentBlock::text(render(envelope))]).into())
        }
        "refused" | "error" => {
            Ok(CallToolResult::error(vec![ContentBlock::text(render(envelope))]).into())
        }
        other => Err(ErrorData::internal_error(
            format!("unexpected gateway statut: {other}"),
            None,
        )),
    }
}

/// The user-visible outcome text: output, then reason, then exit code when nonzero.
pub(super) fn render(envelope: &client::CommandResponse) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(sortie) = &envelope.sortie {
        if !sortie.is_empty() {
            parts.push(sortie.clone());
        }
    }
    if let Some(raison) = &envelope.raison {
        if !raison.is_empty() {
            parts.push(raison.clone());
        }
    }
    if parts.is_empty() {
        format!("(no output) exit code {}", envelope.code_retour)
    } else if envelope.statut == "executed" && envelope.code_retour != 0 {
        parts.push(format!("exit code {}", envelope.code_retour));
        parts.join("\n")
    } else {
        parts.join("\n")
    }
}

/// A tool-level error the agent must see (gateway down, store failure…).
pub(super) fn tool_error(error: impl std::fmt::Display) -> ErrorData {
    ErrorData::internal_error(error.to_string(), None)
}
