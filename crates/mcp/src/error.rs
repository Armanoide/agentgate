//! Fail-closed errors for the MCP front: the gateway half is `client`'s own
//! contract verbatim, the mcp side adds only what happens inside this crate.

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    /// Gateway unreachable or answered dishonestly — client's contract verbatim.
    #[error(transparent)]
    Client(#[from] client::ClientError),
    /// The MRTR round-trip state could not be sealed for the approval form.
    #[error("cannot seal request state: {0}")]
    Seal(String),
}
