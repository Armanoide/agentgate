//! Fake signer client — a fixed 64-byte signature.

use async_trait::async_trait;
use engine::error::CoreError;
use engine::model::SignatureRequest;
use engine::ports::SignerClient;

/// Fake `SignerClient`: returns a fixed 64-byte signature.
#[derive(Default)]
pub struct FakeSignerClient;

#[async_trait]
impl SignerClient for FakeSignerClient {
    async fn sign(&self, _request: &SignatureRequest) -> Result<Vec<u8>, CoreError> {
        Ok(vec![0xAB; 64])
    }
}
