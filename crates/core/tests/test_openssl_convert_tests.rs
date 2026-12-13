// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    PassportValidationError, pkcs7_der_to_pem, pkcs7_signer_cert_summaries, public_key_der_to_pem,
    x509_der_to_pem,
};

use openssl::pkcs7::Pkcs7Flags;
use openssl::stack::Stack;
use openssl::x509::X509;

#[test]
fn converts_x509_der_to_pem_and_public_key_der_to_pem() -> Result<(), PassportValidationError> {
    let cert_pem = include_bytes!("fixtures/test_cert.pem");
    let cert = X509::from_pem(cert_pem).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestSetup,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;
    let cert_der = cert
        .to_der()
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;

    let pem_out = x509_der_to_pem(&cert_der)?;
    assert!(pem_out.contains("BEGIN CERTIFICATE"));

    let pubkey_der = cert
        .public_key()
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?
        .public_key_to_der()
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;
    let pubkey_pem = public_key_der_to_pem(&pubkey_der)?;
    assert!(pubkey_pem.contains("BEGIN PUBLIC KEY"));
    Ok(())
}

#[test]
fn converts_pkcs7_der_to_pem_and_extracts_signers() -> Result<(), PassportValidationError> {
    let key_pair =
        rcgen::KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;
    let params =
        rcgen::CertificateParams::new(vec!["passport.test".to_string()]).map_err(|_| {
            PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::TestSetup,
                reason: rmrtd_core::errors::ErrorReason::InvalidInput,
            }
        })?;
    let cert_rcgen =
        params
            .self_signed(&key_pair)
            .map_err(|_| PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::TestSetup,
                reason: rmrtd_core::errors::ErrorReason::InvalidInput,
            })?;
    let cert = X509::from_der(cert_rcgen.der().as_ref()).map_err(|_| {
        PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        }
    })?;
    let key =
        openssl::pkey::PKey::private_key_from_der(&key_pair.serialize_der()).map_err(|_| {
            PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::TestSetup,
                reason: rmrtd_core::errors::ErrorReason::InvalidInput,
            }
        })?;
    let extra = Stack::new().map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestSetup,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;

    let p7 = openssl::pkcs7::Pkcs7::sign(
        cert.as_ref(),
        key.as_ref(),
        &extra,
        b"passport-openssl-utils-test",
        Pkcs7Flags::BINARY,
    )
    .map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestSetup,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;

    let p7_der = p7
        .to_der()
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;
    let p7_pem = pkcs7_der_to_pem(&p7_der)?;
    assert!(p7_pem.contains("BEGIN PKCS7"));

    let signers = pkcs7_signer_cert_summaries(&p7_der)?;
    assert!(!signers.is_empty());
    assert!(!signers[0].fingerprint_sha1.is_empty());
    Ok(())
}
