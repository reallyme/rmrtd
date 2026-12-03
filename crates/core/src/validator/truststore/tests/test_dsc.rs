// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{dsc_entry_from_der_native, dsc_entry_from_der_openssl};
use crate::errors::{ErrorReason, PassportValidationError};
use rcgen::{CertificateParams, KeyPair, SerialNumber};

#[test]
fn openssl_fallback_parser_matches_native_for_sign_padded_certificate()
-> Result<(), PassportValidationError> {
    let key_pair = KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::TestKeyPair,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let mut params =
        CertificateParams::new(vec!["truststore-dsc.test".to_string()]).map_err(|_| {
            PassportValidationError::InvalidField {
                field: crate::errors::ValidationContext::TestCertificateParams,
                reason: ErrorReason::InvalidInput,
            }
        })?;
    params.serial_number = Some(SerialNumber::from(128_u64));
    let certificate =
        params
            .self_signed(&key_pair)
            .map_err(|_| PassportValidationError::InvalidField {
                field: crate::errors::ValidationContext::TestCertificate,
                reason: ErrorReason::ExternalDependencyFailure,
            })?;
    let der = certificate.der();

    let native = dsc_entry_from_der_native(der.as_ref())?;
    let fallback = dsc_entry_from_der_openssl(der.as_ref())?;

    assert_eq!(native.serial.as_slice(), &[0x80]);
    assert_eq!(native.serial, fallback.serial);
    assert_eq!(native.ski, fallback.ski);
    assert_eq!(native.fingerprint, fallback.fingerprint);
    assert_eq!(native.issuer_hash, fallback.issuer_hash);
    assert_eq!(native.not_before.as_i64(), fallback.not_before.as_i64());
    assert_eq!(native.not_after.as_i64(), fallback.not_after.as_i64());
    Ok(())
}
