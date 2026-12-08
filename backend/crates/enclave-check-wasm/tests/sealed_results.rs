//! Cross-implementation vectors for opening a sealed research result in the
//! browser (ADR 0010 "Sealed and signed result"):
//! `fixtures/research/sealed-results.json`.
//!
//! [`generate`] writes the file from published seeds and a seeded RNG, so it
//! is reproducible: the first test fails if the file and the generator
//! disagree. Regenerate it with
//! `UPDATE_RESEARCH_VECTORS=1 cargo test -p enclave-check-wasm --test sealed_results`.
//!
//! Each response is built the way the enclave builds one (`seal_and_sign` in
//! `platform-api/src/sealed.rs`: seal to the recipient under the result
//! `info`, then sign `info` and the frame), with one thing changed for each
//! refusal. [`accept`] runs the browser's checks in the browser's order
//! (`frontend/src/lib/crypto/researchResult.ts`), and every vector records
//! the step that refuses it; `researchResult.test.ts` checks the same file
//! against the wasm builds, and `platform-api`'s
//! `research_result_vectors.rs` checks that the server's `result_info`
//! builds the same `info`.
//!
//! Every key here is test-only: derived from a seed published in this file,
//! never used for real data (`docs/DATA_POLICY.md`).

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use enclave_check_wasm::verify_result_signature;
use platform_crypto::{
    EnvelopeSuite, ResultSignature, ResultSigningKey, TenantKeypair, hpke_seal_to_tenant_with_rng,
    info,
};
use platform_enclave::bundle::SigningKeysWire;
use rand::rngs::StdRng;
use rand::{Rng as _, RngCore as _, SeedableRng};
use serde_json::{Value, json};

const RNG_SEED: [u8; 32] = *b"sealed result vectors, test-only";
const RECIPIENT_SEED: &str = "test-only research result recipient a";
const OTHER_RECIPIENT_SEED: &str = "test-only research result recipient b";
const CLASSICAL_RECIPIENT_SEED: &str = "test-only classical result recipient";
const SIGNING_SEEDS: ([u8; 32], [u8; 32]) = (
    *b"test-only enclave ed25519 seed a",
    *b"test-only enclave ml-dsa seed a.",
);
const OTHER_SIGNING_SEEDS: ([u8; 32], [u8; 32]) = (
    *b"test-only enclave ed25519 seed b",
    *b"test-only enclave ml-dsa seed b.",
);
const KEY_ID: &str = "test-only-key-set-a";
const TENANT: &str = "11111111-2222-4333-8444-555555555555";
const OTHER_TENANT: &str = "99999999-2222-4333-8444-555555555555";
const GRANT: &str = "6f2c8a2e-aaaa-4bbb-8ccc-000000000001";
const OTHER_GRANT: &str = "6f2c8a2e-aaaa-4bbb-8ccc-000000000002";
const REQUEST_NONCE_SEED: [u8; 32] = *b"test-only request nonce seed a..";
const OTHER_NONCE_SEED: [u8; 32] = *b"test-only request nonce seed b..";
const SQL: &str = "SELECT condition, COUNT(*) AS n FROM health GROUP BY condition";
const OTHER_SQL: &str = "SELECT COUNT(*) AS n FROM health";

/// rand 0.8's `StdRng` behind the `rand_core` 0.10 traits `hpke` takes, as
/// in `envelope-wasm`'s vectors.
struct Rng08(StdRng);

impl rand_core::TryRng for Rng08 {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Rng08 {}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../fixtures/research/sealed-results.json")
}

/// A request nonce drawn from a published seed. The browser draws its own at
/// random; a seeded draw keeps the vectors reproducible, and unlike a
/// repeated byte it shows a nonce reordered or truncated in the binding.
fn request_nonce(seed: [u8; 32]) -> [u8; 32] {
    StdRng::from_seed(seed).r#gen()
}

fn recipient(seed: &str) -> TenantKeypair {
    TenantKeypair::derive(EnvelopeSuite::Hpk2, seed.as_bytes())
}

fn signing_key(seeds: &([u8; 32], [u8; 32])) -> ResultSigningKey {
    ResultSigningKey::from_seeds(&seeds.0, &seeds.1)
}

/// The synthetic result payload: every field of the result contract
/// (`docs/ARCHITECTURE.md`, "Research results").
fn payload() -> Value {
    json!({
        "rows": [{ "condition": "asthma", "n": 14 }, { "condition": "flu", "n": 23 }],
        "row_count": 2, "suppressed_rows": 1, "object_count": 1, "min_cohort": 11,
        "mode": "research", "budget_remaining": 41, "tee_platform": "simulated",
    })
}

/// The result `info` for a request: `research_result(suite, tenant,
/// research_query_binding(grant, nonce, sql, None))`, as `result_info`
/// builds it on the server.
fn result_info(
    suite: EnvelopeSuite,
    tenant: &str,
    grant: &str,
    nonce: &[u8; 32],
    sql: &str,
) -> Vec<u8> {
    let query = info::research_query_binding(grant, nonce, sql, None).expect("binding");
    info::research_result(suite, tenant, query)
}

fn expected_info() -> Vec<u8> {
    result_info(
        EnvelopeSuite::Hpk2,
        TENANT,
        GRANT,
        &request_nonce(REQUEST_NONCE_SEED),
        SQL,
    )
}

fn response(version: u32, key_id: &str, frame: &[u8], ed25519: &[u8], ml_dsa_65: &[u8]) -> Value {
    json!({
        "version": version,
        "key_id": key_id,
        "sealed_result": B64URL.encode(frame),
        "signature": { "ed25519": B64URL.encode(ed25519), "ml_dsa_65": B64URL.encode(ml_dsa_65) },
    })
}

fn flip_last(mut bytes: Vec<u8>) -> Vec<u8> {
    let last = bytes.last_mut().expect("not empty");
    *last ^= 0x01;
    bytes
}

fn seal(rng: &mut Rng08, to: &TenantKeypair, info: &[u8], body: &[u8]) -> Vec<u8> {
    hpke_seal_to_tenant_with_rng(&to.public_key(), info, body, rng).expect("seal")
}

/// A response's frame and signature as the enclave builds them: sealed and
/// signed under one `info`.
fn signed(
    rng: &mut Rng08,
    enclave: &ResultSigningKey,
    to: &TenantKeypair,
    info: &[u8],
    body: &[u8],
) -> (Vec<u8>, ResultSignature) {
    let frame = seal(rng, to, info, body);
    let signature = enclave.sign(info, &frame);
    (frame, signature)
}

fn generate() -> Value {
    let mut rng = Rng08(StdRng::from_seed(RNG_SEED));
    let a = recipient(RECIPIENT_SEED);
    let b = recipient(OTHER_RECIPIENT_SEED);
    let classical = TenantKeypair::derive(EnvelopeSuite::Hpk1, CLASSICAL_RECIPIENT_SEED.as_bytes());
    let enclave = signing_key(&SIGNING_SEEDS);
    let other_enclave = signing_key(&OTHER_SIGNING_SEEDS);
    let body = serde_json::to_vec(&payload()).expect("json");
    let nonce = request_nonce(REQUEST_NONCE_SEED);
    let other_nonce = request_nonce(OTHER_NONCE_SEED);
    let info = expected_info();

    let (frame, sig) = signed(&mut rng, &enclave, &a, &info, &body);
    let ok = response(1, KEY_ID, &frame, &sig.ed25519, &sig.ml_dsa_65);
    let other_sig = other_enclave.sign(&info, &frame);

    let refused = |name: &str, response: Value, step: &str| json!({ "name": name, "response": response, "refused_at": step });
    let with = |field: &str, value: Value| {
        let mut r = ok.clone();
        r[field] = value;
        r
    };
    let rebuilt = |frame: &[u8], sig: &ResultSignature| {
        response(1, KEY_ID, frame, &sig.ed25519, &sig.ml_dsa_65)
    };

    let mut results = vec![json!({ "name": "valid", "response": ok, "refused_at": null })];
    results.push(refused(
        "unknown version",
        with("version", json!(2)),
        "version",
    ));
    results.push(refused(
        "another key set than the query was sealed to",
        with("key_id", json!("test-only-key-set-b")),
        "enclave",
    ));
    results.push(refused(
        "sealed result not base64url",
        with("sealed_result", json!("not base64url!")),
        "malformed",
    ));

    // Classical-only: an HPK1 frame. Refused before the signature, both when
    // signed the way an enclave would sign it for an HPK1 recipient and when
    // signed over the very info the browser expects.
    let v1_info = result_info(EnvelopeSuite::Hpk1, TENANT, GRANT, &nonce, SQL);
    let (frame_v1, sig_v1) = signed(&mut rng, &enclave, &classical, &v1_info, &body);
    results.push(refused(
        "classical-only (HPK1) frame",
        rebuilt(&frame_v1, &sig_v1),
        "suite",
    ));
    let frame_v1_as_v2 = seal(&mut rng, &classical, &info, &body);
    results.push(refused(
        "classical-only (HPK1) frame signed over the expected info",
        rebuilt(&frame_v1_as_v2, &enclave.sign(&info, &frame_v1_as_v2)),
        "suite",
    ));

    // Signature refusals.
    results.push(refused(
        "unsigned",
        with("signature", json!({ "ed25519": "", "ml_dsa_65": "" })),
        "signature",
    ));
    results.push(refused(
        "tampered sealed result",
        response(
            1,
            KEY_ID,
            &flip_last(frame.clone()),
            &sig.ed25519,
            &sig.ml_dsa_65,
        ),
        "signature",
    ));
    results.push(refused(
        "tampered Ed25519 signature",
        response(
            1,
            KEY_ID,
            &frame,
            &flip_last(sig.ed25519.to_vec()),
            &sig.ml_dsa_65,
        ),
        "signature",
    ));
    results.push(refused(
        "tampered ML-DSA-65 signature",
        response(
            1,
            KEY_ID,
            &frame,
            &sig.ed25519,
            &flip_last(sig.ml_dsa_65.clone()),
        ),
        "signature",
    ));
    results.push(refused(
        "signed by another enclave",
        rebuilt(&frame, &other_sig),
        "signature",
    ));
    results.push(refused(
        "Ed25519 from this enclave, ML-DSA-65 from another",
        response(1, KEY_ID, &frame, &sig.ed25519, &other_sig.ml_dsa_65),
        "signature",
    ));
    results.push(refused(
        "ML-DSA-65 from this enclave, Ed25519 from another",
        response(1, KEY_ID, &frame, &other_sig.ed25519, &sig.ml_dsa_65),
        "signature",
    ));
    for (name, wrong_info) in [
        (
            "replayed: the result of another request nonce",
            result_info(EnvelopeSuite::Hpk2, TENANT, GRANT, &other_nonce, SQL),
        ),
        (
            "the result of another grant",
            result_info(EnvelopeSuite::Hpk2, TENANT, OTHER_GRANT, &nonce, SQL),
        ),
        (
            "the result of another query",
            result_info(EnvelopeSuite::Hpk2, TENANT, GRANT, &nonce, OTHER_SQL),
        ),
        (
            "addressed to another researcher",
            result_info(EnvelopeSuite::Hpk2, OTHER_TENANT, GRANT, &nonce, SQL),
        ),
    ] {
        let (frame, sig) = signed(&mut rng, &enclave, &a, &wrong_info, &body);
        results.push(refused(name, rebuilt(&frame, &sig), "signature"));
    }

    // Signed correctly, but sealed to a key this browser does not hold.
    let (frame_b, sig_b) = signed(&mut rng, &enclave, &b, &info, &body);
    results.push(refused(
        "sealed to another key",
        rebuilt(&frame_b, &sig_b),
        "open",
    ));

    // Opens, but is not a result.
    let not_a_result = serde_json::to_vec(&json!({ "rows": "not rows" })).expect("json");
    let (frame_p, sig_p) = signed(&mut rng, &enclave, &a, &info, &not_a_result);
    results.push(refused(
        "opens to something that is not a result",
        rebuilt(&frame_p, &sig_p),
        "payload",
    ));

    let keys = SigningKeysWire::from_verifying_keys(&enclave.verifying_keys());
    json!({
        "description": "Sealed research results for the browser to open (ADR 0010). Test-only: every key, private keys included, derives from a seed published in the generator. Generated by backend/crates/enclave-check-wasm/tests/sealed_results.rs.",
        "request": {
            "researcher_tenant": TENANT,
            "grant_id": GRANT,
            "request_nonce_b64url": B64URL.encode(nonce),
            "sql": SQL,
            "schema_version": null,
        },
        "info_b64url": B64URL.encode(&info),
        "recipient": {
            "suite": "HPK2",
            "seed_utf8": RECIPIENT_SEED,
            "public_b64url": B64URL.encode(a.public_key().to_raw()),
            "private_b64url_test_only": B64URL.encode(&a.to_private_key_bytes().expose()[4..]),
        },
        "enclave": {
            "key_id": KEY_ID,
            "signing_keys": { "ed25519": keys.ed25519, "ml_dsa_65": keys.ml_dsa_65 },
        },
        "payload": payload(),
        "results": results,
    })
}

/// The browser's checks, in its order: the response's version and key set,
/// its encoding, the frame's suite, both signatures over the `info` it
/// recomputes from its own request, the open, and the payload. Returns the
/// step that refused it.
fn accept(vectors: &Value, response: &Value) -> Result<Value, &'static str> {
    if response["version"] != json!(1) {
        return Err("version");
    }
    if response["key_id"] != vectors["enclave"]["key_id"] {
        return Err("enclave");
    }
    let frame = B64URL
        .decode(response["sealed_result"].as_str().ok_or("malformed")?)
        .map_err(|_| "malformed")?;
    if !frame.starts_with(b"HPK2") {
        return Err("suite");
    }
    let info = expected_info();
    let keys = &vectors["enclave"]["signing_keys"];
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    verify_result_signature(
        &text(&keys["ed25519"]),
        &text(&keys["ml_dsa_65"]),
        &text(&response["signature"]["ed25519"]),
        &text(&response["signature"]["ml_dsa_65"]),
        &info,
        &frame,
    )
    .map_err(|_| "signature")?;
    let opened = recipient(RECIPIENT_SEED)
        .open_envelope(&info, &frame)
        .map_err(|_| "open")?;
    let value: Value = serde_json::from_slice(opened.expose()).map_err(|_| "payload")?;
    if !value["rows"].is_array() {
        return Err("payload");
    }
    Ok(value)
}

fn committed() -> Value {
    let path = fixture_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("vector file is JSON")
}

#[test]
fn committed_vectors_match_the_generator() {
    let generated = generate();
    let mut text = serde_json::to_string_pretty(&generated).expect("serialize");
    text.push('\n');
    if std::env::var_os("UPDATE_RESEARCH_VECTORS").is_some() {
        std::fs::write(fixture_path(), &text).expect("write vectors");
    }
    assert_eq!(
        committed(),
        generated,
        "fixtures/research/sealed-results.json is stale; regenerate it (see this file's header)"
    );
}

#[test]
fn each_vector_is_refused_at_its_recorded_step() {
    let vectors = committed();
    let results = vectors["results"].as_array().expect("results");
    assert!(results.len() > 10, "every refusal has a vector");
    for entry in results {
        let name = entry["name"].as_str().expect("name");
        match (
            accept(&vectors, &entry["response"]),
            entry["refused_at"].as_str(),
        ) {
            (Ok(payload), None) => assert_eq!(payload, vectors["payload"], "{name}"),
            (Err(step), Some(recorded)) => assert_eq!(step, recorded, "{name}"),
            (outcome, recorded) => panic!("{name}: {outcome:?}, recorded {recorded:?}"),
        }
    }
}

#[test]
fn the_recorded_info_is_the_result_info_of_the_request() {
    let vectors = committed();
    assert_eq!(
        vectors["info_b64url"].as_str(),
        Some(B64URL.encode(expected_info()).as_str())
    );
    let info = String::from_utf8(expected_info()).expect("utf-8");
    assert!(
        info.starts_with(&format!("research-result-v2|{TENANT}|")),
        "{info}"
    );
}

#[test]
fn signing_keys_derive_from_their_published_seeds() {
    let a = signing_key(&SIGNING_SEEDS).verifying_keys();
    let b = signing_key(&OTHER_SIGNING_SEEDS).verifying_keys();
    assert_ne!(a.ed25519_bytes(), b.ed25519_bytes());
    assert_ne!(a.ml_dsa_65_bytes(), b.ml_dsa_65_bytes());
    let again = signing_key(&SIGNING_SEEDS).verifying_keys();
    assert_eq!(a.ed25519_bytes(), again.ed25519_bytes());
    assert_eq!(a.ml_dsa_65_bytes(), again.ml_dsa_65_bytes());
}

#[test]
fn malformed_signing_keys_are_refused_without_their_contents() {
    let vectors = committed();
    let ok = &vectors["results"][0]["response"];
    let frame = B64URL
        .decode(ok["sealed_result"].as_str().expect("frame"))
        .expect("base64url");
    let sig = &ok["signature"];
    let err = verify_result_signature(
        "short",
        vectors["enclave"]["signing_keys"]["ml_dsa_65"]
            .as_str()
            .expect("key"),
        sig["ed25519"].as_str().expect("sig"),
        sig["ml_dsa_65"].as_str().expect("sig"),
        &expected_info(),
        &frame,
    )
    .expect_err("refused");
    assert_eq!(err, "the enclave's result-signing keys are malformed");
}
