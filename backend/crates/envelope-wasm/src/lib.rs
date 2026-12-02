//! The tenant envelope seal and open, built for wasm32 and loaded only by
//! the browser's crypto worker (`frontend/src/lib/crypto/envelope.ts`).
//!
//! It is `platform-crypto`'s own envelope code, so the browser and the
//! enclave share one implementation. Sealing needs only the recipient's
//! public key. Opening takes the device's 32-byte X-Wing seed, which the
//! worker decrypts just before the call (ADR 0007, "Browser private-key
//! storage"); this module zeroizes its copies before returning. The drive KEK
//! and per-file keys never enter this module's memory.
//!
//! The browser is on the hybrid suite (`HPK2`, ADR 0007): this module accepts
//! only `HPK2` recipient keys, refuses `HPK1` frames, and builds `-v2` info
//! strings, so it never pairs an envelope with another suite's info string.
//! A research query is sealed to the enclave's `HPK2` request key (ADR
//! 0010): `seal_research_query` builds that info string itself.
//!
//! The functions without `wasm_bindgen` hold the logic and are tested
//! natively; the exported wrappers only convert errors.

use platform_crypto::{
    CryptoError, EnvelopeSuite, SuitePolicy, TenantKeypair, TenantPublicKey, hpke_seal_to_tenant,
    info,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

/// The one suite the browser seals and opens with.
const SUITE: EnvelopeSuite = EnvelopeSuite::Hpk2;
/// An X-Wing private key is a 32-byte seed (ADR 0007).
const SEED_BYTES: usize = 32;

/// The `HPK2` keypair of a raw X-Wing seed. The framed copy is zeroized
/// here; the caller zeroizes `seed`.
fn hpk2_keypair(seed: &[u8]) -> Result<TenantKeypair, CryptoError> {
    if seed.len() != SEED_BYTES {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut framed = Vec::with_capacity(4 + SEED_BYTES);
    framed.extend_from_slice(&SUITE.magic());
    framed.extend_from_slice(seed);
    let keypair = TenantKeypair::from_private_key_bytes(&framed, SuitePolicy::only(SUITE));
    framed.zeroize();
    keypair
}

/// Seal `plaintext` to a raw `HPK2` tenant public key under `info`,
/// returning the framed `HPK2` envelope. A classical (`HPK1`) key is refused.
pub fn seal_envelope(
    recipient_public_key: &[u8],
    info: &[u8],
    mut plaintext: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let sealed = TenantPublicKey::from_raw(recipient_public_key, SuitePolicy::only(SUITE))
        .and_then(|recipient| hpke_seal_to_tenant(&recipient, info, &plaintext));
    // The JavaScript caller keeps its own copy; this one is wasm memory that
    // is reused, never returned to the browser.
    plaintext.zeroize();
    sealed
}

/// Open an `HPK2` envelope with the device's X-Wing seed; an `HPK1` frame is
/// refused. The seed is zeroized here whether or not the open succeeds; the
/// JavaScript caller zeroizes its own copy.
pub fn open_envelope(
    mut private_key: Vec<u8>,
    info: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let opened =
        hpk2_keypair(&private_key).and_then(|keypair| keypair.open_envelope(info, envelope));
    private_key.zeroize();
    // `SecretBytes` zeroizes its buffer on drop, but the `Vec` returned to
    // JavaScript is a plain copy: wasm-bindgen copies it out and frees it
    // without zeroing, so its bytes can linger in wasm linear memory until
    // the allocator reuses them.
    opened.map(|plaintext| plaintext.expose().to_vec())
}

/// The raw `HPK2` public key (1216 bytes) of an X-Wing seed, for enrollment.
/// The seed is zeroized here; the caller zeroizes its own copy.
pub fn public_key_from_private_key(mut private_key: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let public = hpk2_keypair(&private_key).map(|keypair| keypair.public_key());
    private_key.zeroize();
    public.map(|key| key.to_raw())
}

/// The `info` string for one object of a steward upload. Each field is
/// refused if empty or if it contains the separator.
pub fn steward_upload_info(
    tenant: &str,
    dataset: &str,
    object: &str,
) -> Result<Vec<u8>, CryptoError> {
    Ok(info::steward_upload(
        SUITE,
        info::check_field(tenant)?,
        info::check_field(dataset)?,
        info::check_field(object)?,
    ))
}

/// The `info` string for a connector object, checked as
/// [`steward_upload_info`].
pub fn connector_object_info(
    tenant: &str,
    connector: &str,
    object: &str,
) -> Result<Vec<u8>, CryptoError> {
    Ok(info::connector_object(
        SUITE,
        info::check_field(tenant)?,
        info::check_field(connector)?,
        info::check_field(object)?,
    ))
}

/// The `info` string for a connector snapshot manifest, checked as
/// [`steward_upload_info`].
pub fn snapshot_manifest_info(
    tenant: &str,
    connector: &str,
    version: &str,
) -> Result<Vec<u8>, CryptoError> {
    Ok(info::snapshot_manifest(
        SUITE,
        info::check_field(tenant)?,
        info::check_field(connector)?,
        info::check_field(version)?,
    ))
}

/// The `info` string for a result sealed to a researcher, checked as
/// [`steward_upload_info`].
pub fn research_result_info(researcher_tenant: &str, query: &str) -> Result<Vec<u8>, CryptoError> {
    Ok(info::research_result(
        SUITE,
        info::check_field(researcher_tenant)?,
        info::check_field(query)?,
    ))
}

/// Seal a research query's plaintext to the enclave's `HPK2` request key,
/// under the `info` string for the researcher `tenant` and `grant_id` (ADR
/// 0010 "Sealed request"). An `HPK1` key is refused.
pub fn seal_research_query(
    request_key: &[u8],
    tenant: &str,
    grant_id: &str,
    mut plaintext: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let sealed = TenantPublicKey::from_raw(request_key, SuitePolicy::only(EnvelopeSuite::Hpk2))
        .and_then(|key| {
            let info = info::research_query(EnvelopeSuite::Hpk2, tenant, grant_id)?;
            hpke_seal_to_tenant(&key, &info, &plaintext)
        });
    plaintext.zeroize();
    sealed
}

/// The `query` field of a research result's `info` string. The grant id is
/// checked as [`steward_upload_info`] checks fields; the request nonce must be
/// 32 bytes.
pub fn research_query_binding(
    grant_id: &str,
    request_nonce: &[u8],
    sql: &str,
    schema_version: Option<String>,
) -> Result<String, CryptoError> {
    let request_nonce: &[u8; 32] = request_nonce
        .try_into()
        .map_err(|_| CryptoError::InvalidInfoField)?;
    info::research_query_binding(grant_id, request_nonce, sql, schema_version.as_deref())
}

// ── wasm exports ─────────────────────────────────────────────────────────────
//
// Error messages are `CryptoError`'s, which carry no key material or data.

fn js_error(err: CryptoError) -> JsError {
    JsError::new(&err.to_string())
}

#[wasm_bindgen(js_name = sealEnvelope)]
pub fn seal_envelope_js(
    recipient_public_key: &[u8],
    info: &[u8],
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    seal_envelope(recipient_public_key, info, plaintext).map_err(js_error)
}

#[wasm_bindgen(js_name = openEnvelope)]
pub fn open_envelope_js(
    private_key: Vec<u8>,
    info: &[u8],
    envelope: &[u8],
) -> Result<Vec<u8>, JsError> {
    open_envelope(private_key, info, envelope).map_err(js_error)
}

#[wasm_bindgen(js_name = publicKeyFromPrivateKey)]
pub fn public_key_from_private_key_js(private_key: Vec<u8>) -> Result<Vec<u8>, JsError> {
    public_key_from_private_key(private_key).map_err(js_error)
}

#[wasm_bindgen(js_name = stewardUploadInfo)]
pub fn steward_upload_info_js(
    tenant: &str,
    dataset: &str,
    object: &str,
) -> Result<Vec<u8>, JsError> {
    steward_upload_info(tenant, dataset, object).map_err(js_error)
}

#[wasm_bindgen(js_name = connectorObjectInfo)]
pub fn connector_object_info_js(
    tenant: &str,
    connector: &str,
    object: &str,
) -> Result<Vec<u8>, JsError> {
    connector_object_info(tenant, connector, object).map_err(js_error)
}

#[wasm_bindgen(js_name = snapshotManifestInfo)]
pub fn snapshot_manifest_info_js(
    tenant: &str,
    connector: &str,
    version: &str,
) -> Result<Vec<u8>, JsError> {
    snapshot_manifest_info(tenant, connector, version).map_err(js_error)
}

#[wasm_bindgen(js_name = sealResearchQuery)]
pub fn seal_research_query_js(
    request_key: &[u8],
    tenant: &str,
    grant_id: &str,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    seal_research_query(request_key, tenant, grant_id, plaintext).map_err(js_error)
}

#[wasm_bindgen(js_name = researchQueryBinding)]
pub fn research_query_binding_js(
    grant_id: &str,
    request_nonce: &[u8],
    sql: &str,
    schema_version: Option<String>,
) -> Result<String, JsError> {
    research_query_binding(grant_id, request_nonce, sql, schema_version).map_err(js_error)
}

#[wasm_bindgen(js_name = researchResultInfo)]
pub fn research_result_info_js(researcher_tenant: &str, query: &str) -> Result<Vec<u8>, JsError> {
    research_result_info(researcher_tenant, query).map_err(js_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform_crypto::{EnvelopeSuite, TenantKeypair};

    /// The 32-byte X-Wing seed: the framed export without its 4-byte magic.
    fn seed_of(keypair: &TenantKeypair) -> Vec<u8> {
        keypair.to_private_key_bytes().expose()[4..].to_vec()
    }

    #[test]
    fn sealed_envelope_opens_with_the_recipient_key() {
        let keypair = TenantKeypair::generate(EnvelopeSuite::Hpk2);
        let info = steward_upload_info("t", "d", "o").expect("info");
        let envelope =
            seal_envelope(&keypair.public_key().to_raw(), &info, b"rows".to_vec()).expect("seal");
        assert_eq!(envelope[..4], *b"HPK2");
        let opened = keypair.open_envelope(&info, &envelope).expect("open");
        assert_eq!(opened.expose(), b"rows");
    }

    #[test]
    fn open_round_trips_with_the_raw_seed() {
        let keypair = TenantKeypair::generate(EnvelopeSuite::Hpk2);
        let seed = seed_of(&keypair);
        assert_eq!(seed.len(), 32);
        let public = public_key_from_private_key(seed.clone()).expect("public key");
        assert_eq!(public.len(), 1216);
        assert_eq!(public, keypair.public_key().to_raw());
        let info = research_result_info("t", "q").expect("info");
        let envelope = seal_envelope(&public, &info, b"result".to_vec()).expect("seal");
        assert_eq!(
            open_envelope(seed.clone(), &info, &envelope).expect("open"),
            b"result"
        );
        assert!(matches!(
            open_envelope(seed, b"other", &envelope),
            Err(CryptoError::OpenFailed)
        ));
    }

    #[test]
    fn research_query_seal_opens_under_the_hpk2_info() {
        let enclave = TenantKeypair::generate(EnvelopeSuite::Hpk2);
        let envelope =
            seal_research_query(&enclave.public_key().to_raw(), "t", "g", b"{}".to_vec())
                .expect("seal");
        assert_eq!(envelope[..4], *b"HPK2");
        let info = info::research_query(EnvelopeSuite::Hpk2, "t", "g").expect("info");
        let opened = enclave.open_envelope(&info, &envelope).expect("open");
        assert_eq!(opened.expose(), b"{}");
    }

    #[test]
    fn research_query_seal_refuses_hpk1() {
        let classical = TenantKeypair::generate(EnvelopeSuite::Hpk1)
            .public_key()
            .to_raw();
        assert!(matches!(
            seal_research_query(&classical, "t", "g", b"{}".to_vec()),
            Err(CryptoError::SuiteRefused)
        ));
    }

    #[test]
    fn research_query_seal_refuses_bad_fields() {
        let key = TenantKeypair::generate(EnvelopeSuite::Hpk2)
            .public_key()
            .to_raw();
        for (tenant, grant) in [("", "g"), ("t", "a|b")] {
            assert!(matches!(
                seal_research_query(&key, tenant, grant, b"{}".to_vec()),
                Err(CryptoError::InvalidInfoField)
            ));
        }
    }

    #[test]
    fn seal_refuses_a_classical_recipient() {
        let classical = TenantKeypair::generate(EnvelopeSuite::Hpk1)
            .public_key()
            .to_raw();
        assert!(matches!(
            seal_envelope(&classical, b"i", b"x".to_vec()),
            Err(CryptoError::SuiteRefused)
        ));
    }

    #[test]
    fn open_refuses_an_hpk1_frame() {
        let classical = TenantKeypair::generate(EnvelopeSuite::Hpk1);
        let info = research_result_info("t", "q").expect("info");
        let envelope = platform_crypto::hpke_seal_to_tenant(&classical.public_key(), &info, b"old")
            .expect("seal");
        assert_eq!(envelope[..4], *b"HPK1");
        let seed = seed_of(&TenantKeypair::generate(EnvelopeSuite::Hpk2));
        assert!(matches!(
            open_envelope(seed, &info, &envelope),
            Err(CryptoError::SuiteMismatch)
        ));
    }

    #[test]
    fn open_refuses_a_malformed_seed() {
        for seed in [vec![], vec![1u8; 31], vec![1u8; 33]] {
            assert!(matches!(
                open_envelope(seed.clone(), b"i", b"HPK2"),
                Err(CryptoError::InvalidKeyLength)
            ));
            assert!(matches!(
                public_key_from_private_key(seed),
                Err(CryptoError::InvalidKeyLength)
            ));
        }
    }

    #[test]
    fn info_builders_use_the_hybrid_version() {
        let starts = |info: Vec<u8>, prefix: &str| assert!(info.starts_with(prefix.as_bytes()));
        starts(
            steward_upload_info("t", "d", "o").expect("info"),
            "steward-upload-v2|",
        );
        starts(
            connector_object_info("t", "c", "o").expect("info"),
            "tenant-envelope-v2|",
        );
        starts(
            snapshot_manifest_info("t", "c", "v").expect("info"),
            "tenant-snapshot-manifest-v2|",
        );
        starts(
            research_result_info("t", "q").expect("info"),
            "research-result-v2|",
        );
    }

    #[test]
    fn seal_refuses_a_malformed_public_key() {
        for raw in [&[][..], &[1u8; 31], &[1u8; 33]] {
            assert!(matches!(
                seal_envelope(raw, b"i", b"x".to_vec()),
                Err(CryptoError::InvalidPublicKey)
            ));
        }
    }

    #[test]
    fn info_builders_refuse_empty_and_separator_fields() {
        assert!(steward_upload_info("", "d", "o").is_err());
        assert!(steward_upload_info("t", "d|x", "o").is_err());
        assert!(connector_object_info("t", "c", "").is_err());
        assert!(snapshot_manifest_info("t|", "c", "v").is_err());
        assert!(research_result_info("t", "q|").is_err());
    }
}
