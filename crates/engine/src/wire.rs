//! The agent→gateway wire contract: the signing namespace and the signed body.

pub const AUTH_NAMESPACE: &str = "agentgate-auth";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SignedBody {
    pub commande: String,
    pub cible: String,
    pub user: String,
    pub ts: u64,
}
