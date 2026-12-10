#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use platform_crypto::{CryptoError, EnvelopeSuite, SuitePolicy, TenantKeypair, TenantPublicKey};

static KEYPAIRS: LazyLock<[TenantKeypair; 2]> = LazyLock::new(|| {
    [
        TenantKeypair::generate(EnvelopeSuite::Hpk1),
        TenantKeypair::generate(EnvelopeSuite::Hpk2),
    ]
});

fuzz_target!(|input: (&[u8], &[u8])| {
    let (info, envelope) = input;
    for keypair in KEYPAIRS.iter() {
        assert!(keypair.open_envelope(info, envelope).is_err());
    }
    // Only an X-Wing key's length can parse, and even then it may be refused
    // if its ML-KEM half is not canonical; an X25519 key is refused as its
    // suite.
    let parsed = TenantPublicKey::from_raw(envelope, SuitePolicy::PRODUCTION);
    assert!(parsed.is_err() || envelope.len() == 1216);
    if envelope.len() == 32 {
        assert!(matches!(parsed, Err(CryptoError::SuiteRefused)));
    }
    let _ = TenantKeypair::from_private_key_bytes(envelope, SuitePolicy::PRODUCTION);
});
