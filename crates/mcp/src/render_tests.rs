use super::render::{deny_reason, render};
use rmcp::model::ElicitationAction;

#[test]
fn explicit_deny_decision_is_not_treated_as_unreadable() {
    // an accepted form answering "deny" is a human denial, not the
    // fail-closed catch-all — the reason must say so, honestly
    assert_eq!(
        deny_reason(ElicitationAction::Accept, Some("deny")),
        "denied in approval dialog"
    );
    assert_ne!(
        deny_reason(ElicitationAction::Accept, Some("deny")),
        "no readable decision — denied"
    );
    assert_eq!(
        deny_reason(ElicitationAction::Accept, None),
        "no readable decision — denied"
    );
    assert_eq!(
        deny_reason(ElicitationAction::Decline, None),
        "declined in approval dialog"
    );
}

#[test]
fn render_carries_sortie_then_raison_then_exit_code() {
    let envelope = client::CommandResponse {
        statut: "executed".into(),
        sortie: Some("out".into()),
        raison: None,
        id: None,
        code_retour: 1,
    };
    assert_eq!(render(&envelope), "out\nexit code 1");
    let envelope = client::CommandResponse {
        statut: "executed".into(),
        sortie: None,
        raison: None,
        id: None,
        code_retour: 0,
    };
    assert_eq!(render(&envelope), "(no output) exit code 0");
}
