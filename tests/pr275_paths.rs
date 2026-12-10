//! Exercises every path changed by rustls-platform-verifier PR #275.
//!
//! The network tests use the Unix fallback on both Linux and Termux; on Android
//! they go through the new `InnerVerifier` delegation. The mock-chain tests
//! only apply off Android, where `new_with_extra_roots`/`new_with_fake_root`
//! remain available.

use rustls::version::{TLS12, TLS13};
use rustls::{ProtocolVersion, DEFAULT_VERSIONS};
use termux_verifier_probe::get;

#[cfg(not(target_os = "android"))]
use std::sync::Arc;

#[cfg(not(target_os = "android"))]
use rustls::client::danger::ServerCertVerifier;
#[cfg(not(target_os = "android"))]
use rustls::crypto::CryptoProvider;
#[cfg(not(target_os = "android"))]
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

#[cfg(not(target_os = "android"))]
macro_rules! mock {
    ($file:literal) => {
        include_bytes!(concat!(
            "../rustls-platform-verifier/rustls-platform-verifier/src/tests/verification_mock/",
            $file
        ))
    };
}

#[test]
fn platform_verifier_accepts_valid_cert_tls13() {
    let (version, response) = get("example.com", &[&TLS13]).unwrap();
    assert_eq!(version, ProtocolVersion::TLSv1_3);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[test]
fn platform_verifier_accepts_valid_cert_tls12() {
    let (version, response) = get("example.com", &[&TLS12]).unwrap();
    assert_eq!(version, ProtocolVersion::TLSv1_2);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[test]
fn platform_verifier_rejects_untrusted_cert() {
    let err = get("self-signed.badssl.com", DEFAULT_VERSIONS).unwrap_err();
    assert!(err.to_string().contains("certificate"), "{err:?}");
}

#[cfg(not(target_os = "android"))]
#[test]
fn extra_roots_verifier_accepts_mock_chain() {
    let provider = provider();
    let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots([root()], provider)
        .expect("extra roots verifier");
    assert!(!verifier.supported_verify_schemes().is_empty());
    verify(&verifier, "example.com").expect("chain signed by the extra root should verify");
}

#[cfg(not(target_os = "android"))]
#[test]
fn fake_root_verifier_rejects_wrong_host() {
    let verifier = rustls_platform_verifier::verifier_for_dbg(root(), provider());
    assert!(verify(&*verifier, "wrong.example.com").is_err());
}

#[cfg(not(target_os = "android"))]
fn provider() -> Arc<CryptoProvider> {
    #[expect(deprecated, reason = "ring keeps the Termux cross-build simple")]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

#[cfg(not(target_os = "android"))]
fn root() -> CertificateDer<'static> {
    CertificateDer::from(mock!("root1.crt").to_vec())
}

#[cfg(not(target_os = "android"))]
fn verify(
    verifier: &dyn ServerCertVerifier,
    host: &str,
) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
    let leaf = CertificateDer::from(mock!("root1-int1-ee_example.com-good.crt").to_vec());
    let intermediate = CertificateDer::from(mock!("root1-int1.crt").to_vec());
    let name = ServerName::try_from(host).expect("valid host");
    verifier.verify_server_cert(&leaf, &[intermediate], &name, &[], UnixTime::now())
}
