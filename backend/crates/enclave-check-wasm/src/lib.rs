//! The enclave evidence checks (ADR 0010, `verifyAttestation`), built for
//! wasm32 and loaded only by the researcher's crypto worker
//! (`frontend/src/lib/crypto/enclaveCheck.ts`), so steward pages never fetch
//! them. They are `platform-enclave`'s own checks, the ones the server runs.
//! The check of a sealed result's signatures (`verifyResultSignature`) is
//! here too, for the same reason: only a researcher receives results, and
//! the ML-DSA-65 verifier stays out of the steward's seal module.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use platform_crypto::ResultSignature;
use platform_enclave::bundle::{AttestationBundle, SigningKeysWire, VerifiedBundle, verify_bundle};
use platform_enclave::config::ConfigPolicy;
use platform_enclave::token::{BROWSER_ATTESTATION_AUDIENCE, JwkSet, ReleasePolicy, TokenVerifier};
use wasm_bindgen::prelude::*;

/// Run the evidence checks (ADR 0010) on an `/api/v1/attestation` bundle
/// against a 32-byte `challenge` and the attestation key set. `simulator`
/// picks the simulator's configuration policy, otherwise the release one.
pub fn verify_attestation(
    bundle_json: &str,
    challenge: &[u8],
    jwks_json: &str,
    issuer: &str,
    image_digests: Vec<String>,
    simulator: bool,
) -> Result<VerifiedBundle, String> {
    let bundle: AttestationBundle =
        serde_json::from_str(bundle_json).map_err(|_| "malformed attestation bundle".to_owned())?;
    let challenge: &[u8; 32] = challenge
        .try_into()
        .map_err(|_| "the challenge must be 32 bytes".to_owned())?;
    let key_set_error = |detail: &dyn std::fmt::Display| format!("attestation key set: {detail}");
    let jwks: JwkSet = serde_json::from_str(jwks_json).map_err(|e| key_set_error(&e))?;
    let verifier = TokenVerifier::new(
        &jwks,
        issuer,
        BROWSER_ATTESTATION_AUDIENCE,
        ReleasePolicy {
            allowed_image_digests: image_digests,
        },
    )
    .map_err(|e| key_set_error(&e))?;
    let policy = if simulator {
        ConfigPolicy::SIMULATOR
    } else {
        ConfigPolicy::RELEASE
    };
    verify_bundle(&bundle, challenge, &verifier, policy).map_err(|e| e.to_string())
}

/// Whether the key set holds the key the bundle's token names, by
/// `TokenVerifier`'s rule; false when either doesn't parse. ADR 0010: when it
/// doesn't, the browser fetches the key set once more, past its HTTP cache.
pub fn key_set_holds_token_key(bundle_json: &str, jwks_json: &str) -> bool {
    let (Ok(bundle), Ok(jwks)) = (
        serde_json::from_str::<AttestationBundle>(bundle_json),
        serde_json::from_str::<JwkSet>(jwks_json),
    ) else {
        return false;
    };
    // `knows_kid` reads only the key set, so the issuer and policy are unused.
    let policy = ReleasePolicy {
        allowed_image_digests: Vec::new(),
    };
    TokenVerifier::new(&jwks, "", BROWSER_ATTESTATION_AUDIENCE, policy)
        .is_ok_and(|verifier| verifier.knows_kid(&bundle.token))
}

/// Check a sealed research result's two signatures (ADR 0010 "Sealed and
/// signed result") over `info` and `frame`, against the result-signing keys
/// of the enclave the browser verified. Keys and signatures are base64url
/// without padding, as the bundle and the response carry them. Both
/// signatures must verify; the refusal names which input was at fault, never
/// its contents.
pub fn verify_result_signature(
    signing_ed25519: &str,
    signing_ml_dsa_65: &str,
    signature_ed25519: &str,
    signature_ml_dsa_65: &str,
    info: &[u8],
    frame: &[u8],
) -> Result<(), String> {
    let keys = SigningKeysWire {
        ed25519: signing_ed25519.to_owned(),
        ml_dsa_65: signing_ml_dsa_65.to_owned(),
    }
    .to_verifying_keys()
    .map_err(|_| "the enclave's result-signing keys are malformed".to_owned())?;
    let malformed = || "the result's signature is malformed".to_owned();
    let decode = |b64: &str| URL_SAFE_NO_PAD.decode(b64).map_err(|_| malformed());
    let signature =
        ResultSignature::from_bytes(&decode(signature_ed25519)?, &decode(signature_ml_dsa_65)?)
            .map_err(|_| malformed())?;
    keys.verify(info, frame, &signature).map_err(|_| {
        "the result's signature does not verify against the verified enclave".to_owned()
    })
}

// ── wasm exports ─────────────────────────────────────────────────────────────
//
// Error messages are the failed check's message, which carries no token
// contents or key material.

/// The verified bundle as JSON (`VerifiedBundle`'s fields); the error is the
/// refusal's message, which names a check and carries no token contents.
#[wasm_bindgen(js_name = verifyAttestation)]
pub fn verify_attestation_js(
    bundle_json: &str,
    challenge: &[u8],
    jwks_json: &str,
    issuer: &str,
    image_digests: Vec<String>,
    simulator: bool,
) -> Result<String, JsError> {
    let verified = verify_attestation(
        bundle_json,
        challenge,
        jwks_json,
        issuer,
        image_digests,
        simulator,
    )
    .map_err(|message| JsError::new(&message))?;
    serde_json::to_string(&verified).map_err(|e| JsError::new(&e.to_string()))
}

#[wasm_bindgen(js_name = keySetHoldsTokenKey)]
pub fn key_set_holds_token_key_js(bundle_json: &str, jwks_json: &str) -> bool {
    key_set_holds_token_key(bundle_json, jwks_json)
}

#[wasm_bindgen(js_name = verifyResultSignature)]
pub fn verify_result_signature_js(
    signing_ed25519: &str,
    signing_ml_dsa_65: &str,
    signature_ed25519: &str,
    signature_ml_dsa_65: &str,
    info: &[u8],
    frame: &[u8],
) -> Result<(), JsError> {
    verify_result_signature(
        signing_ed25519,
        signing_ml_dsa_65,
        signature_ed25519,
        signature_ml_dsa_65,
        info,
        frame,
    )
    .map_err(|message| JsError::new(&message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
    use platform_enclave::simulated_token::{SIMULATED_IMAGE_DIGEST, SimulatedClaims, TokenSigner};
    use platform_enclave::token::BROWSER_ATTESTATION_AUDIENCE;
    use serde_json::Value;
    use std::time::Duration;

    const VECTORS: &str = include_str!("../../../../fixtures/attestation/bundles.json");
    const ISSUER: &str = "http://sim-attestation:8070";
    const CHALLENGE: [u8; 32] = [9; 32];

    /// The vector's bundle with a token minted for `CHALLENGE`, and the
    /// key set that verifies it.
    fn minted(name: &str) -> (String, String) {
        let vectors: Value = serde_json::from_str(VECTORS).expect("vectors");
        let entry = &vectors["bundles"][name];
        let env = serde_json::from_value(entry["env"].clone()).expect("env");
        let signer = TokenSigner::generate(
            ISSUER,
            SimulatedClaims {
                env,
                ..SimulatedClaims::default()
            },
        );
        let nonces = [
            B64URL.encode(CHALLENGE),
            entry["binding_nonce"].as_str().expect("nonce").to_owned(),
        ];
        let token = signer.sign(
            BROWSER_ATTESTATION_AUDIENCE,
            &nonces,
            Duration::from_secs(600),
        );
        let mut bundle = entry["bundle"].clone();
        bundle["token"] = Value::String(token);
        (
            bundle.to_string(),
            serde_json::to_string(&signer.jwks()).expect("jwks"),
        )
    }

    fn verify(name: &str, challenge: &[u8], simulator: bool) -> Result<VerifiedBundle, String> {
        let (bundle, jwks) = minted(name);
        verify_attestation(
            &bundle,
            challenge,
            &jwks,
            ISSUER,
            vec![SIMULATED_IMAGE_DIGEST.to_owned()],
            simulator,
        )
    }

    #[test]
    fn verifies_a_bound_bundle() {
        let key_id =
            serde_json::from_str::<Value>(VECTORS).expect("vectors")["bundles"]["bound"]["bundle"]
                ["key_id"]
                .as_str()
                .expect("key id")
                .to_owned();
        let v = verify("bound", &CHALLENGE, true).expect("verifies");
        assert_eq!(v.key_id, key_id);
    }

    #[test]
    fn release_refuses_a_loosened_configuration() {
        let err = verify("loosened", &CHALLENGE, false).expect_err("refused");
        assert!(err.starts_with("check 5 (configuration)"), "{err}");
        verify("loosened", &CHALLENGE, true).expect("the simulator allows it");
    }

    #[test]
    fn an_html_key_set_is_refused() {
        let (bundle, _) = minted("bound");
        let err = verify_attestation(&bundle, &CHALLENGE, "<html>", ISSUER, vec![], false)
            .expect_err("refused");
        assert!(err.starts_with("attestation key set"), "{err}");
    }

    #[test]
    fn the_key_set_holds_the_token_key_only_when_its_kid_matches() {
        let (bundle, jwks) = minted("bound");
        let (_, other_jwks) = minted("bound");
        assert!(key_set_holds_token_key(&bundle, &jwks));
        assert!(!key_set_holds_token_key(&bundle, &other_jwks));
        assert!(!key_set_holds_token_key(&bundle, "<html>"));
        assert!(!key_set_holds_token_key("{}", &jwks));
    }

    #[test]
    fn an_hpk1_request_key_is_refused() {
        let err = verify("hpk1", &CHALLENGE, true).expect_err("refused");
        assert!(err.contains("No downgrade"), "{err}");
    }

    #[test]
    fn a_short_challenge_is_refused() {
        assert_eq!(
            verify("bound", &CHALLENGE[..31], true).expect_err("refused"),
            "the challenge must be 32 bytes"
        );
    }

    #[test]
    fn a_malformed_bundle_is_refused() {
        let (_, jwks) = minted("bound");
        assert_eq!(
            verify_attestation("{}", &CHALLENGE, &jwks, ISSUER, vec![], false)
                .expect_err("refused"),
            "malformed attestation bundle"
        );
    }
}
