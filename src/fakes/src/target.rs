//! Fake target executor — echoes a canned output, no SSH.

use async_trait::async_trait;
use engine::error::CoreError;
use engine::model::{Command, ExecOutput, SshCreds};
use engine::ports::TargetExecutor;

/// Fake `TargetExecutor`: echoes a canned output, no SSH.
#[derive(Default)]
pub struct FakeTargetExecutor;

#[async_trait]
impl TargetExecutor for FakeTargetExecutor {
    async fn execute(&self, command: &Command, _creds: &SshCreds) -> Result<ExecOutput, CoreError> {
        Ok(ExecOutput {
            stdout: format!("fake-exec: {}", command.raw),
            stderr: String::new(),
            exit_code: 0,
        })
    }
}
