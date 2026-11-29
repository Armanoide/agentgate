//! The signed-body wire contract — the gateway verifies the same shape.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use crate::error::ClientError;
use engine::wire::AUTH_NAMESPACE;

/// Sign the raw body bytes and build the `X-Agent-Signature` header — the exact
/// wire shape the gateway's auth contract verifies.
pub(crate) fn signature_header(key: &PrivateKey, body: &[u8]) -> Result<String, ClientError> {
    let sig = key
        .sign(AUTH_NAMESPACE, HashAlg::Sha256, body)
        .map_err(|e| ClientError::Usage(format!("cannot sign request body: {e}")))?;
    let pem = sig
        .to_pem(LineEnding::LF)
        .map_err(|e| ClientError::Usage(format!("cannot encode signature: {e}")))?;
    Ok(BASE64.encode(pem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use ssh_key::Algorithm;

    /// The client's signing wire shape must verify against the registered key —
    /// the same contract the gateway's auth module enforces.
    #[test]
    fn signing_a_body_verifies_against_the_registered_pubkey() {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
        let public = key.public_key();
        let body =
            br#"{"commande":"df -h","cible":"machineA","user":"agent","ts":1750000000}"#.to_vec();

        let header = signature_header(&key, &body).expect("sign");
        let pem = BASE64.decode(header.trim()).expect("valid base64 header");
        let sig: ssh_key::SshSig = String::from_utf8(pem)
            .expect("utf8 pem")
            .parse()
            .expect("valid ssh signature");

        public
            .verify(AUTH_NAMESPACE, &body, &sig)
            .expect("signature must verify against the registered key");
    }
}
