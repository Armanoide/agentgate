//! Memory credentials provider — a fixed throwaway cert with a 10-min TTL.

use application::ports::CredsProvider;
use async_trait::async_trait;
use domain::error::CoreError;
use domain::model::SshCreds;
use std::time::Duration;

/// Memory `CredsProvider`: returns a fixed throwaway cert with a 10-min TTL.
#[derive(Default)]
pub struct MemoryCredsProvider;

#[async_trait]
impl CredsProvider for MemoryCredsProvider {
    async fn get_ssh_creds(
        &self,
        _target_host: &str,
        user: &str,
    ) -> Result<(SshCreds, Duration), CoreError> {
        let creds = SshCreds {
            username: user.to_string(),
            private_key_pem: "-----FAKE PRIVATE KEY-----".to_string(),
            certificate_pem: Some("-----FAKE CERTIFICATE-----".to_string()),
        };
        Ok((creds, Duration::from_secs(600)))
    }
}
