// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::{ErrorReason, PassportValidationError, TrustStorePath};
use rmrtd_crypto::encoding::{encode_tlv, encode_wire_tag};
use rmrtd_crypto::protocol_primitives::{decode_oid_der, decode_oid_value};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom, fill_random_with};
use zeroize::ZeroizeOnDrop;

struct FailedEntropy;
impl SecureRandom for FailedEntropy {
    fn fill_secure(&mut self, output: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        output.fill(0xA5);
        Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}

#[test]
fn entropy_failure_erases_partial_output() {
    let mut output = [0x42; 32];
    assert!(matches!(
        fill_random_with(&mut FailedEntropy, &mut output, RngOutputKind::Generic),
        Err(PassportValidationError::Validation(
            ErrorReason::ExternalDependencyFailure
        ))
    ));
    assert_eq!(output, [0; 32]);
}

#[test]
fn errors_hold_no_heap_owners_and_redact_paths() {
    assert!(!std::mem::needs_drop::<PassportValidationError>());
    let error = PassportValidationError::TrustStoreMissing {
        path: TrustStorePath::from_path(std::path::Path::new("/private/identity")),
    };
    assert!(!format!("{error:?} {error}").contains("identity"));
}

#[test]
fn oid_decodes_multioctet_first_subidentifier() -> Result<(), PassportValidationError> {
    // X.690 8.19.4: 40*2 + 999 = 1079 = base-128 0x88 0x37.
    assert_eq!(decode_oid_der(&[0x06, 0x03, 0x88, 0x37, 0x03])?, "2.999.3");
    Ok(())
}

#[test]
fn oid_rejects_nonminimal_unterminated_and_overflowing_arcs() {
    for body in [
        &[0x80, 0x01][..],
        &[0x81][..],
        &[0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00][..],
    ] {
        assert!(matches!(
            decode_oid_value(body),
            Err(PassportValidationError::InvalidAsn1Value(_))
        ));
    }
    let mut der = vec![0x06, 0x88];
    der.extend_from_slice(&usize::MAX.to_be_bytes());
    assert!(decode_oid_der(&der).is_err());
}

#[test]
fn wire_tags_preserve_all_octets_and_reject_bad_continuations()
-> Result<(), PassportValidationError> {
    assert_eq!(
        encode_tlv(0x7F81FF7F, &[0x01])?,
        [0x7F, 0x81, 0xFF, 0x7F, 0x01, 0x01]
    );
    for invalid in [0, 0x5F, 0x5F80, 0x5F8001, 0x5F0101, 0x6001] {
        assert!(encode_wire_tag(invalid).is_err());
    }
    Ok(())
}

#[test]
fn sensitive_owner_debug_is_redacted() -> Result<(), PassportValidationError> {
    fn protected<T: ZeroizeOnDrop>(_: &T) {}
    fn protected_type<T: ZeroizeOnDrop>() {}
    protected_type::<rmrtd_core::BacKey>();
    protected_type::<rmrtd_core::PaceKeySpec>();
    protected_type::<rmrtd_core::PaceSecretKeySpec>();
    protected_type::<rmrtd_core::ServerChallenge>();
    let bytes = rmrtd_types::SensitiveBytes::from_vec(b"SYNTHETIC-IDENTITY".to_vec());
    protected(&bytes);
    assert!(!format!("{bytes:?}").contains("SYNTHETIC-IDENTITY"));
    Ok(())
}

#[test]
fn shared_aead_interoperates_with_openssl_and_authenticates_aad()
-> Result<(), PassportValidationError> {
    let key = [0x11; 32];
    let nonce = [0x22; 12];
    for length in [0, 1, 15, 16, 17, 1024] {
        let plaintext = zeroize::Zeroizing::new(vec![0xA5; length]);
        let (ciphertext, tag) = rmrtd_crypto::aead::encrypt_aes256_gcm_detached(
            &key,
            &nonce,
            b"bound-session",
            &plaintext,
        )?;
        let recovered = zeroize::Zeroizing::new(
            openssl::symm::decrypt_aead(
                openssl::symm::Cipher::aes_256_gcm(),
                &key,
                Some(&nonce),
                b"bound-session",
                &ciphertext,
                &tag,
            )
            .map_err(|_| PassportValidationError::Validation(ErrorReason::CryptoOperationFailed))?,
        );
        assert_eq!(*recovered, *plaintext);
        assert!(
            openssl::symm::decrypt_aead(
                openssl::symm::Cipher::aes_256_gcm(),
                &key,
                Some(&nonce),
                b"other-session",
                &ciphertext,
                &tag
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn certificate_and_provider_fallback_boundaries_reject_trailing_objects()
-> Result<(), PassportValidationError> {
    let certificate = pem::parse(include_bytes!("fixtures/test_cert.pem"))
        .map_err(|_| PassportValidationError::Validation(ErrorReason::ParseFailed))?;
    let mut der = certificate.into_contents();
    der.extend_from_slice(&[0x05, 0]);
    assert!(rmrtd_crypto::x509::X509CertificateSummary::from_der(&der).is_err());
    assert!(rmrtd_core::validator::truststore::dsc::dsc_entry_from_der(&der).is_err());
    assert!(rmrtd_core::validator::truststore::dn::issuer_hash_from_certificate_der(&der).is_err());
    assert!(
        rmrtd_core::validator::truststore::ski::extract_ski_from_certificate_der(&der).is_err()
    );
    assert!(
        rmrtd_core::validator::truststore::ski::extract_aki_from_certificate_der(&der).is_err()
    );
    Ok(())
}

#[test]
fn challenge_time_overflow_is_typed_and_does_not_request_entropy() {
    let result = rmrtd_core::issue_server_challenge_with_rng(
        "session",
        rmrtd_core::ChallengeKind::ActiveAuthentication,
        rmrtd_core::ChallengePolicy::default(),
        time::UtcDateTime::MAX,
        &mut FailedEntropy,
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeGeneration(
            ErrorReason::ArithmeticOverflow
        ))
    ));
}

#[test]
fn challenge_entropy_failure_never_returns_a_partial_challenge() {
    let result = rmrtd_core::issue_server_challenge_with_rng(
        "session",
        rmrtd_core::ChallengeKind::ActiveAuthentication,
        rmrtd_core::ChallengePolicy::default(),
        time::UtcDateTime::UNIX_EPOCH,
        &mut FailedEntropy,
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::Validation(
            ErrorReason::ExternalDependencyFailure
        ))
    ));
}
