//! The agent→gateway wire contract: the signing namespace and the signed body.

pub const AUTH_NAMESPACE: &str = "agentgate-auth";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignedBody {
    pub commande: String,
    pub cible: String,
    pub user: String,
    pub ts: u64,
}

/// The gateway→agent response envelope — `statut` drives the flow, `id` rides
/// on pending answers. `code_retour` is required: a malformed envelope must
/// not silently parse as exit code 0.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CommandResponse {
    pub statut: String,
    pub sortie: Option<String>,
    pub raison: Option<String>,
    pub id: Option<String>,
    pub code_retour: i32,
}
