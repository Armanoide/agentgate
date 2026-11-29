//! One scope to approve/deny: the exact request identity keyed by the store.

/// Identity of the scope to approve — keyed by the store.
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
