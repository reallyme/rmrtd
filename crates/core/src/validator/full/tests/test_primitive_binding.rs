// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{minimal_aa_request, x509_proc};
use crate::errors::{ErrorReason, PassportValidationError, ValidationContext};
use openssl::pkey::PKey;
use rmrtd_proto::ActiveAuthenticationProof;
fn failure() -> PassportValidationError {
    x509_proc(ValidationContext::TestSetup, ErrorReason::InvalidInput)
}
#[test]
fn rsa_key_cannot_be_used_under_an_ecdsa_algorithm_label() -> Result<(), PassportValidationError> {
    let public = PKey::public_key_from_pem(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/positive/aa_iso9796_rsa_public.pem"
    )))
    .map_err(|_| failure())?;
    let raw = public.public_key_to_der().map_err(|_| failure())?;
    let dg15 = crate::dg::encoding::encode_lds_envelope(0x6f, &raw).map_err(|_| failure())?;
    let mut request = minimal_aa_request();
    request.evidence.get_or_insert_default().aa_signature = None;
    request.challenge_proof = ActiveAuthenticationProof {
        challenge_nonce: [1; 8].to_vec().into(),
        challenge_signature: [1; 128].to_vec().into(),
        signature_alg: "ES256".into(),
    }
    .into();
    assert!(matches!(
        super::verify_active_authentication(&request, Some(&dg15), None),
        Err(PassportValidationError::ActiveAuthentication(
            ErrorReason::UnsupportedOperation
        ))
    ));
    Ok(())
}
#[test]
fn recovered_signature_digest_is_bound_to_the_declared_algorithm()
-> Result<(), PassportValidationError> {
    let public = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/positive/aa_iso9796_rsa_public.pem"
    ));
    let signature = hex::decode(
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/positive/aa_iso9796_signature.hex"
        ))
        .trim(),
    )
    .map_err(|_| failure())?;
    let nonce = hex::decode(
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/positive/aa_iso9796_nonce.hex"
        ))
        .trim(),
    )
    .map_err(|_| failure())?;
    for algorithm in [
        "RS_ISO9796_2_SHA224",
        "RS_ISO9796_2_SHA256",
        "RS_ISO9796_2_SHA384",
        "RS_ISO9796_2_SHA512",
    ] {
        assert!(matches!(
            crate::verify_rsa_iso9796_2_signature_with_public_key_pem(
                public, &signature, &nonce, algorithm
            ),
            Err(PassportValidationError::ActiveAuthentication(
                ErrorReason::IntegrityVerificationFailed | ErrorReason::IntegrityHashMismatch
            ))
        ));
    }
    Ok(())
}

#[test]
fn rsa_recovery_bounds_representatives_before_native_allocation() {
    let key = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/positive/aa_iso9796_rsa_public.pem"
    ));
    for length in [0, 1, 127, 129, 1025] {
        assert!(matches!(
            crate::verify_rsa_iso9796_2_signature_with_public_key_pem(
                key,
                &vec![0; length],
                &[0; 8],
                "RS_ISO9796_2_SHA1"
            ),
            Err(PassportValidationError::ActiveAuthentication(
                ErrorReason::InvalidLength
            ))
        ));
    }
    assert!(matches!(
        crate::verify_rsa_iso9796_2_signature_with_public_key_pem(
            &[0; 8193],
            &[0; 128],
            &[0; 8],
            "RS_ISO9796_2_SHA1"
        ),
        Err(PassportValidationError::ActiveAuthentication(
            ErrorReason::InvalidLength
        ))
    ));
}
