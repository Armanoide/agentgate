//! Memory signer client — a fixed 64-byte signature.

use application::ports::SignerClient;
use async_trait::async_trait;
use domain::error::CoreError;
use domain::model::SignatureRequest;

/// Memory `SignerClient`: returns a fixed 64-byte signature.
#[derive(Default)]
pub struct MemorySignerClient;

#[async_trait]
impl SignerClient for MemorySignerClient {
    async fn sign(&self, _request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
        Ok(vec![0xAB; 64])
    }
}
