//! Typed test fixtures shared across crates — keygen + signed requests for
//! the golden suites. Dev-dependency only: never linked into a binary.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use domain::wire::AUTH_NAMESPACE;
use rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, PrivateKey};

/// An Ed25519 keypair generated fresh for a test — public side written out as
/// openssh. The signing key is returned for tests that sign directly.
pub struct KeyPair {
    pub key: PrivateKey,
    pub public: String,
}

/// Generate a fresh Ed25519 keypair.
pub fn keypair() -> KeyPair {
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("keygen");
    let public = key.public_key().to_openssh().expect("openssh");
    KeyPair { key, public }
}

/// Sign a body under an arbitrary namespace.
pub fn sign_ns(key: &PrivateKey, body: &[u8], namespace: &str) -> String {
    let sig = key.sign(namespace, HashAlg::Sha256, body).expect("sign");
    BASE64.encode(sig.to_pem(ssh_key::LineEnding::LF).expect("pem"))
}

/// Sign a body under the auth namespace — the golden-path header form.
pub fn sign(key: &PrivateKey, body: &[u8]) -> String {
    sign_ns(key, body, AUTH_NAMESPACE)
}
