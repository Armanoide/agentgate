//! Memory target executor — echoes a canned output, no SSH.

use application::ports::TargetExecutor;
use async_trait::async_trait;
use domain::error::CoreError;
use domain::model::{Command, ExecOutput, SshCreds};

/// Memory `TargetExecutor`: echoes a canned output, no SSH.
#[derive(Default)]
pub struct MemoryTargetExecutor;

#[async_trait]
impl TargetExecutor for MemoryTargetExecutor {
    async fn execute(&self, command: &Command, _creds: &SshCreds) -> Result<ExecOutput, CoreError> {
        Ok(ExecOutput {
            stdout: format!("fake-exec: {}", command.raw),
            stderr: String::new(),
            exit_code: 0,
        })
    }
}
