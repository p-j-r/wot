//! Shared Ed25519 X.509 SPKI extraction and TLS 1.3 pinned server certificate verification.

use std::sync::Arc;

use ed25519_dalek::{Signature, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, Error as RustlsError, PeerIncompatible,
    SignatureScheme,
};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

/// RFC 8410 OID for Ed25519 SubjectPublicKeyInfo (`1.3.101.112`).
pub const OID_ED25519: &str = "1.3.101.112";

/// Extract and curve-validate the raw 32-byte Ed25519 public key from a DER-encoded X.509 leaf
/// certificate's SubjectPublicKeyInfo.
pub fn extract_ed25519_pubkey_from_cert(cert_der: &[u8]) -> Result<[u8; 32], RustlsError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let bytes: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(bytes)
}

/// Verify a raw TLS 1.3 signature `(scheme, signature_bytes)` over `message` using strict Ed25519
/// verification against the leaf certificate's SPKI public key.
pub fn verify_ed25519_cert_signature_raw(
    message: &[u8],
    cert_der: &[u8],
    scheme: SignatureScheme,
    signature_bytes: &[u8],
) -> Result<HandshakeSignatureValid, RustlsError> {
    if scheme != SignatureScheme::ED25519 {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ));
    }
    let pk = extract_ed25519_pubkey_from_cert(cert_der)?;
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let sig_bytes: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadSignature))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(message, &sig)
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadSignature))?;
    Ok(HandshakeSignatureValid::assertion())
}

/// Verify a TLS 1.3 handshake transcript signature using strict Ed25519 verification against the
/// leaf certificate's SPKI public key.
pub fn verify_ed25519_tls13_signature(
    message: &[u8],
    cert_der: &[u8],
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, RustlsError> {
    verify_ed25519_cert_signature_raw(message, cert_der, dss.scheme, dss.signature())
}

/// TLS 1.3 `ServerCertVerifier` pinning an exact 32-byte Ed25519 SubjectPublicKeyInfo public key.
#[derive(Debug, Clone)]
pub struct PinnedEd25519ServerCertVerifier {
    expected_pubkey: [u8; 32],
}

impl PinnedEd25519ServerCertVerifier {
    /// Construct a verifier pinned to `expected_pubkey`.
    #[must_use]
    pub const fn new(expected_pubkey: [u8; 32]) -> Self {
        Self { expected_pubkey }
    }

    /// Construct an `Arc<Self>` ready for `ClientConfig::dangerous().with_custom_certificate_verifier(...)`.
    #[must_use]
    pub fn arc(expected_pubkey: [u8; 32]) -> Arc<Self> {
        Arc::new(Self::new(expected_pubkey))
    }

    /// Return the pinned 32-byte Ed25519 public key.
    #[must_use]
    pub const fn expected_pubkey(&self) -> &[u8; 32] {
        &self.expected_pubkey
    }
}

impl ServerCertVerifier for PinnedEd25519ServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = extract_ed25519_pubkey_from_cert(end_entity.as_ref())?;
        if actual != self.expected_pubkey {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_ed25519_tls13_signature(message, cert.as_ref(), dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_ed25519_cert() -> (CertificateDer<'static>, [u8; 32]) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 keygen");
        let raw = kp.public_key_raw();
        assert_eq!(raw.len(), 32);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(raw);
        let cert = rcgen::CertificateParams::new(vec!["wot.local".to_string()])
            .expect("cert params")
            .self_signed(&kp)
            .expect("self signed");
        (cert.der().clone(), pk)
    }

    #[test]
    fn spki_pin_verifier_accepts_matching_ed25519_and_rejects_mismatch() {
        let (cert_der, pk) = make_ed25519_cert();
        let extracted = extract_ed25519_pubkey_from_cert(cert_der.as_ref()).expect("extract spki");
        assert_eq!(extracted, pk);

        let server_name = ServerName::try_from("wot.local").expect("server name");
        let now = UnixTime::now();

        let verifier = PinnedEd25519ServerCertVerifier::new(pk);
        assert!(
            verifier
                .verify_server_cert(&cert_der, &[], &server_name, &[], now)
                .is_ok()
        );

        let mut wrong_pk = pk;
        wrong_pk[0] ^= 0xff;
        let wrong_verifier = PinnedEd25519ServerCertVerifier::new(wrong_pk);
        let err = wrong_verifier
            .verify_server_cert(&cert_der, &[], &server_name, &[], now)
            .expect_err("mismatched pin must fail");
        assert_eq!(
            err,
            RustlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        );
    }

    #[test]
    fn spki_extractor_rejects_non_ed25519_certificate() {
        let kp =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ecdsa keygen");
        let cert = rcgen::CertificateParams::new(vec!["wot.local".to_string()])
            .expect("cert params")
            .self_signed(&kp)
            .expect("self signed");
        let err = extract_ed25519_pubkey_from_cert(cert.der().as_ref())
            .expect_err("non-Ed25519 SPKI must be rejected");
        assert_eq!(
            err,
            RustlsError::InvalidCertificate(CertificateError::BadEncoding)
        );
    }

    #[test]
    fn tls13_signature_helper_validates_strict_ed25519() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(&sk.to_bytes());
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8),
            &rcgen::PKCS_ED25519,
        )
        .expect("pkcs8 keypair");
        let cert = rcgen::CertificateParams::new(vec!["wot.local".to_string()])
            .expect("cert params")
            .self_signed(&kp)
            .expect("self signed");
        assert_eq!(
            extract_ed25519_pubkey_from_cert(cert.der().as_ref()).expect("spki"),
            pk_bytes
        );

        let msg = b"TLS 1.3, server CertificateVerify\x00transcript-digest";
        let sig = sk.sign(msg);
        assert!(
            verify_ed25519_cert_signature_raw(
                msg,
                cert.der().as_ref(),
                SignatureScheme::ED25519,
                &sig.to_bytes(),
            )
            .is_ok()
        );
        assert!(
            verify_ed25519_cert_signature_raw(
                msg,
                cert.der().as_ref(),
                SignatureScheme::ECDSA_NISTP256_SHA256,
                &sig.to_bytes(),
            )
            .is_err()
        );
        assert!(
            verify_ed25519_cert_signature_raw(
                msg,
                cert.der().as_ref(),
                SignatureScheme::ED25519,
                &[0u8; 64],
            )
            .is_err()
        );
    }
}
