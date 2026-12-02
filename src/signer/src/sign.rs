//! Pure signing core — payload, validation, grant decision, signature.

use engine::error::CoreError;
use engine::grant::{decode_grant, matches};
use engine::model::SignatureRequest;
use signature::Signer;

/// Fields that would break the line-delimited wire contract are refused
/// outright — the payload must never be ambiguous about which value is which.
pub fn validate_request(request: &SignatureRequest) -> Result<(), CoreError> {
    for field in [
        &request.agent,
        &request.family,
        &request.target_host,
        &request.host_key,
        &request.command_raw,
    ] {
        if field.contains('\n') || field.contains('\r') {
            return Err(CoreError::Signer(
                "request fields must not contain newlines".into(),
            ));
        }
    }
    Ok(())
}

/// Canonical signed bytes, versioned so a future format change can never be
/// replayed against an old verifier. No trailing newline — both sides pin it.
pub fn payload(request: &SignatureRequest, ttl_secs: u64) -> Vec<u8> {
    format!(
        "agentgate-sign:v1\nagent={agent}\nfamily={family}\ntarget_host={target_host}\nhost_key={host_key}\ncommand={command_raw}\nttl={ttl_secs}",
        agent = request.agent,
        family = request.family,
        target_host = request.target_host,
        host_key = request.host_key,
        command_raw = request.command_raw,
        ttl_secs = ttl_secs,
    )
    .into_bytes()
}

/// Pure grant decision — the same scope contract as the gateway's store.
pub fn decide_grant(
    pttl_ms: Option<i64>,
    grant_json: Option<&str>,
    request: &SignatureRequest,
) -> Result<(), CoreError> {
    // PTTL alone judges validity: -2 (absent), -1 (no TTL) and 0 all
    // fail-closed — a grant without a Redis TTL is not an approval.
    if pttl_ms.unwrap_or(0) <= 0 {
        return Err(CoreError::GrantStore("grant missing or expired".into()));
    }
    let raw = grant_json.ok_or_else(|| CoreError::GrantStore("grant unreadable".into()))?;
    let grant = decode_grant(raw).map_err(|_| CoreError::GrantStore("grant unreadable".into()))?;
    if !matches(
        &grant,
        &request.agent,
        &request.family,
        &request.target_host,
    ) {
        return Err(CoreError::GrantStore("grant scope mismatch".into()));
    }
    Ok(())
}

/// Raw 64-byte Ed25519 signature over the canonical payload.
pub fn sign_with_key(
    key: &ssh_key::PrivateKey,
    request: &SignatureRequest,
    ttl_secs: u64,
) -> Result<Vec<u8>, CoreError> {
    let message = payload(request, ttl_secs);
    let sig = key
        .try_sign(&message)
        .map_err(|e| CoreError::Signer(format!("sign: {e}")))?;
    Ok(sig.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::grant::encode_grant;
    use engine::model::Grant;
    use signature::Verifier;
    use ssh_key::Algorithm;

    fn request() -> SignatureRequest {
        SignatureRequest {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            target_host: "machineA".into(),
            host_key: "ssh-ed25519 AAAA_TEST machineA".into(),
            command_raw: "docker restart nginx".into(),
        }
    }

    fn grant_json() -> String {
        encode_grant(&Grant {
            agent: "harnessA".into(),
            family: "docker restart".into(),
            target_host: "machineA".into(),
        })
    }

    #[test]
    fn payload_is_exact_versioned_bytes_without_trailing_newline() {
        let r = request();
        assert_eq!(
            String::from_utf8(payload(&r, 3600)),
            Ok("agentgate-sign:v1\nagent=harnessA\nfamily=docker restart\ntarget_host=machineA\nhost_key=ssh-ed25519 AAAA_TEST machineA\ncommand=docker restart nginx\nttl=3600".to_string())
        );
    }

    #[test]
    fn request_with_newlines_is_refused() {
        let mut r = request();
        r.command_raw = "ls\nttl=99999".into();
        assert!(matches!(validate_request(&r), Err(CoreError::Signer(_))));
        r.command_raw = "docker restart nginx".into();
        assert!(validate_request(&r).is_ok());
    }

    #[test]
    fn decide_fails_closed_on_every_missing_or_mismatched_input() {
        let r = request();
        for pttl in [None, Some(0), Some(-2)] {
            assert!(matches!(
                decide_grant(pttl, Some(&grant_json()), &r),
                Err(CoreError::GrantStore(m)) if m == "grant missing or expired"
            ));
        }
        for json in [None, Some("not json"), Some(r#"{"agent":"a"}"#)] {
            assert!(matches!(
                decide_grant(Some(1000), json, &r),
                Err(CoreError::GrantStore(m)) if m == "grant unreadable"
            ));
        }
        let other = encode_grant(&Grant {
            agent: "harnessB".into(),
            family: "docker restart".into(),
            target_host: "machineA".into(),
        });
        assert!(matches!(
            decide_grant(Some(1000), Some(&other), &r),
            Err(CoreError::GrantStore(m)) if m == "grant scope mismatch"
        ));
        assert!(decide_grant(Some(1000), Some(&grant_json()), &r).is_ok());
    }

    #[test]
    fn signature_is_raw_64_bytes_over_the_payload() {
        let key =
            ssh_key::PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("keygen");
        let r = request();
        let sig = sign_with_key(&key, &r, 3600).expect("sign");
        assert_eq!(sig.len(), 64);
        let sig = ssh_key::Signature::new(Algorithm::Ed25519, sig).expect("sig");
        // PublicKey::verify (inherent) is the sshsig flavor — call the raw trait
        Verifier::verify(key.public_key(), &payload(&r, 3600), &sig).expect("verifies");
        // a one-second-shifted ttl must NOT verify — the binding is exact
        let shifted = payload(&r, 3599);
        assert!(Verifier::verify(key.public_key(), &shifted, &sig).is_err());
    }
}
