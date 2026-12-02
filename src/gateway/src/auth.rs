//! Registered-key parsing and signature verification. The agent identity is
//! whoever's registered key verifies the signature — it is never read from
//! the request.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use engine::config::GatewayConfig;
use engine::error::CoreError;
use ssh_key::{PublicKey, SshSig};

/// Namespace agents sign under — fixed by the contract, never configurable;
/// re-exported so tests and the client share the wire contract. Each endpoint
/// verifies under its own namespace — a captured `/command` signature must
/// never replay onto `/status` or `/decision`.
pub use engine::wire::{AUTH_NAMESPACE, DECISION_NAMESPACE, STATUS_NAMESPACE};

/// One registered agent: its OpenSSH public key and the name to report.
#[derive(Clone, Debug)]
pub struct RegisteredKey {
    pub name: String,
    pub key: PublicKey,
}

/// Parse the `[[agents]]` matrix into verifiable keys. Any unparsable key
/// fails the whole parse — a gateway that can't tell its agents apart must
/// not boot.
pub fn parse_registered_keys(config: &GatewayConfig) -> Result<Vec<RegisteredKey>, CoreError> {
    config
        .agents
        .iter()
        .map(|agent| {
            let key: PublicKey = agent.public_key.parse().map_err(|e| {
                CoreError::Config(format!("agent {}: invalid public key: {e}", agent.name))
            })?;
            Ok(RegisteredKey {
                name: agent.name.clone(),
                key,
            })
        })
        .collect()
}

/// Verify a base64(PEM) SSH signature over the raw request body under the
/// endpoint's namespace. Returns the authenticated agent name; `Err(reason)`
/// is a refusal reason, never an identity.
pub fn authenticate(
    keys: &[RegisteredKey],
    raw_body: &[u8],
    header: Option<&str>,
    namespace: &str,
) -> Result<String, String> {
    let header = header.ok_or("missing signature header")?;
    let pem = BASE64
        .decode(header.trim())
        .map_err(|_| "malformed signature header")?;
    let signature: SshSig = String::from_utf8(pem)
        .ok()
        .and_then(|text| text.parse::<SshSig>().ok())
        .ok_or("malformed signature")?;
    for registered in keys {
        if registered
            .key
            .verify(namespace, raw_body, &signature)
            .is_ok()
        {
            return Ok(registered.name.clone());
        }
    }
    Err("unknown key or invalid signature".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use ssh_key::{Algorithm, HashAlg, PrivateKey};

    fn sign(key: &PrivateKey, body: &[u8], namespace: &str) -> String {
        let sig = key
            .sign(namespace, HashAlg::Sha256, body)
            .expect("sign must succeed");
        let pem = sig.to_pem(ssh_key::LineEnding::LF).expect("pem encode");
        BASE64.encode(pem)
    }

    fn agent_config(name: &str, public_key: &str) -> GatewayConfig {
        let toml = format!(
            r#"listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"

[[agents]]
name = "{name}"
public_key = "{public_key}"
"#
        );
        GatewayConfig::from_toml(&toml).expect("config must parse")
    }

    fn keypair() -> (PrivateKey, String) {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
        let public = key.public_key().to_openssh().expect("openssh");
        (key, public)
    }

    #[test]
    fn parse_registered_keys_rejects_unparsable_key() {
        let config = agent_config("harnessA", "not-a-key");
        let err = parse_registered_keys(&config).expect_err("bad key must fail");
        assert!(matches!(err, CoreError::Config(_)));
        assert!(err.to_string().contains("harnessA"), "{err}");
    }

    #[test]
    fn parse_registered_keys_accepts_valid_key() {
        let (_, public) = keypair();
        let config = agent_config("harnessA", &public);
        let keys = parse_registered_keys(&config).expect("valid key must parse");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "harnessA");
    }

    #[test]
    fn valid_signature_returns_agent_name() {
        let (key, public) = keypair();
        let config = agent_config("harnessA", &public);
        let keys = parse_registered_keys(&config).unwrap();
        let body = br#"{"commande":"df -h"}"#;
        let header = sign(&key, body, AUTH_NAMESPACE);
        let agent =
            authenticate(&keys, body, Some(&header), AUTH_NAMESPACE).expect("valid signature");
        assert_eq!(agent, "harnessA");
    }

    #[test]
    fn bad_signature_is_refused() {
        let (_, public) = keypair();
        let (other_key, _) = keypair();
        let config = agent_config("harnessA", &public);
        let keys = parse_registered_keys(&config).unwrap();
        let body = br#"{"commande":"df -h"}"#;
        // signed by a different key than the registered one
        let header = sign(&other_key, body, AUTH_NAMESPACE);
        let err = authenticate(&keys, body, Some(&header), AUTH_NAMESPACE)
            .expect_err("bad signature must fail");
        assert!(err.contains("unknown key or invalid signature"), "{err}");
    }

    #[test]
    fn signature_over_different_body_is_refused() {
        let (key, public) = keypair();
        let config = agent_config("harnessA", &public);
        let keys = parse_registered_keys(&config).unwrap();
        let header = sign(&key, b"the real body", AUTH_NAMESPACE);
        let err = authenticate(&keys, b"tampered body", Some(&header), AUTH_NAMESPACE)
            .expect_err("body mismatch must fail");
        assert!(!err.is_empty());
    }

    #[test]
    fn namespace_mismatch_is_refused() {
        let (key, public) = keypair();
        let config = agent_config("harnessA", &public);
        let keys = parse_registered_keys(&config).unwrap();
        let body = b"body";
        let header = sign(&key, body, "some-other-namespace");
        let err =
            authenticate(&keys, body, Some(&header), AUTH_NAMESPACE).expect_err("wrong namespace");
        assert!(!err.is_empty());
    }

    #[test]
    fn missing_header_is_refused() {
        let keys = vec![];
        let err = authenticate(&keys, b"body", None, AUTH_NAMESPACE).expect_err("missing header");
        assert!(err.contains("missing signature header"), "{err}");
    }

    #[test]
    fn malformed_base64_and_malformed_pem_are_refused() {
        let keys = vec![];
        let err = authenticate(&keys, b"body", Some("!!! not base64 !!!"), AUTH_NAMESPACE)
            .expect_err("bad base64");
        assert!(err.contains("malformed signature header"), "{err}");
        let err = authenticate(
            &keys,
            b"body",
            Some(&BASE64.encode("not a pem")),
            AUTH_NAMESPACE,
        )
        .expect_err("bad pem");
        assert!(err.contains("malformed signature"), "{err}");
    }
}
