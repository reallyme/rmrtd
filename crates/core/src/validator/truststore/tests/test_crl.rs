// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    crl_entry_from_der, crl_entry_from_der_native, crl_entry_from_der_openssl,
    revoked_serials_from_crl_der_native, revoked_serials_from_crl_der_openssl,
};
use crate::errors::{ErrorReason, PassportValidationError};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber, date_time_ymd,
};

#[test]
fn parses_crl_time_boundary_between_utc_and_generalized_time() -> Result<(), PassportValidationError>
{
    let issuer_key = KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::TestIssuerKey,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let mut issuer_params = CertificateParams::new(vec!["truststore-crl.test".to_string()])
        .map_err(|_| PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TestIssuerParams,
            reason: ErrorReason::InvalidInput,
        })?;
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = Issuer::new(issuer_params, &issuer_key);

    let this_update = date_time_ymd(2049, 12, 31);
    let next_update = date_time_ymd(2050, 1, 1);
    let expected_this = this_update.unix_timestamp();
    let expected_next = next_update.unix_timestamp();

    let crl_params = CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = crl_params
        .signed_by(&issuer)
        .map_err(|_| PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TestCrlSign,
            reason: ErrorReason::ExternalDependencyFailure,
        })?;

    let entry = crl_entry_from_der(crl.der().as_ref())?;
    assert_eq!(entry.this_update.as_i64(), expected_this);
    assert_eq!(
        entry.next_update.map(|value| value.as_i64()),
        Some(expected_next)
    );
    Ok(())
}

#[test]
fn parses_crl_generalized_time_fields_after_2050() -> Result<(), PassportValidationError> {
    let issuer_key = KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::TestIssuerKey,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let mut issuer_params = CertificateParams::new(vec!["truststore-crl.test".to_string()])
        .map_err(|_| PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TestIssuerParams,
            reason: ErrorReason::InvalidInput,
        })?;
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = Issuer::new(issuer_params, &issuer_key);

    let this_update = date_time_ymd(2051, 2, 3);
    let next_update = date_time_ymd(2051, 3, 4);
    let expected_this = this_update.unix_timestamp();
    let expected_next = next_update.unix_timestamp();

    let crl_params = CertificateRevocationListParams {
        this_update,
        next_update,
        crl_number: SerialNumber::from(2_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = crl_params
        .signed_by(&issuer)
        .map_err(|_| PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TestCrlSign,
            reason: ErrorReason::ExternalDependencyFailure,
        })?;

    let entry = crl_entry_from_der(crl.der().as_ref())?;
    assert_eq!(entry.this_update.as_i64(), expected_this);
    assert_eq!(
        entry.next_update.map(|value| value.as_i64()),
        Some(expected_next)
    );
    Ok(())
}

#[test]
fn openssl_fallback_parser_matches_native_for_sign_padded_revocation()
-> Result<(), PassportValidationError> {
    let issuer_key = KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::TestIssuerKey,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let mut issuer_params = CertificateParams::new(vec!["truststore-crl.test".to_string()])
        .map_err(|_| PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TestIssuerParams,
            reason: ErrorReason::InvalidInput,
        })?;
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = Issuer::new(issuer_params, &issuer_key);

    let crl_params = CertificateRevocationListParams {
        this_update: date_time_ymd(2049, 12, 31),
        next_update: date_time_ymd(2050, 1, 1),
        crl_number: SerialNumber::from(42_u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(128_u64),
            revocation_time: date_time_ymd(2049, 12, 30),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = crl_params
        .signed_by(&issuer)
        .map_err(|_| PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TestCrlSign,
            reason: ErrorReason::ExternalDependencyFailure,
        })?;
    let der = crl.der();

    let native = crl_entry_from_der_native(der.as_ref())?;
    let fallback = crl_entry_from_der_openssl(der.as_ref())?;
    assert_eq!(native.issuer_hash, fallback.issuer_hash);
    assert_eq!(native.fingerprint, fallback.fingerprint);
    assert_eq!(native.this_update.as_i64(), fallback.this_update.as_i64());
    assert_eq!(
        native.next_update.map(|value| value.as_i64()),
        fallback.next_update.map(|value| value.as_i64())
    );
    let native_serials = revoked_serials_from_crl_der_native(der.as_ref())?;
    let fallback_serials = revoked_serials_from_crl_der_openssl(der.as_ref())?;
    assert_eq!(native_serials, fallback_serials);
    assert_eq!(native_serials.len(), 1);
    assert_eq!(
        native_serials
            .first()
            .map(crate::errors::SerialBytes::as_slice),
        Some(&[0x80][..])
    );
    assert!(crl_entry_from_der(der.as_ref()).is_ok());
    Ok(())
}
