//! Signing-key loading — fail-closed on permissions or key shape.

use engine::error::CoreError;
use std::path::Path;

/// Load the signing key, fail-closed: unreadable file, any group/other
/// permission bit (read or write), or anything that is not an ed25519 key
/// refuses the boot.
pub fn load_signing_key(path: &Path) -> Result<ssh_key::PrivateKey, CoreError> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| CoreError::Config(format!("key {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| CoreError::Config(format!("key {}: {e}", path.display())))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(CoreError::Config(format!(
                "key {} must be owner-only readable, mode is {:o}",
                path.display(),
                mode & 0o777
            )));
        }
    }
    let key = ssh_key::PrivateKey::from_openssh(&pem)
        .map_err(|e| CoreError::Config(format!("key {}: {e}", path.display())))?;
    if key.algorithm() != ssh_key::Algorithm::Ed25519 {
        return Err(CoreError::Config("signer is ed25519-only".into()));
    }
    Ok(key)
}
