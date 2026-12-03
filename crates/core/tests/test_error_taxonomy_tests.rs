// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::{DataGroupValidationError, PassportValidationError, SecureMessagingError};

#[test]
fn stable_codes_for_core_errors_are_machine_readable() {
    let err =
        PassportValidationError::MissingField(rmrtd_core::errors::ValidationContext::SessionId);
    assert_eq!(err.stable_code(), "REQ_MISSING_FIELD");

    let err =
        PassportValidationError::InvalidAsn1Value(rmrtd_core::errors::ErrorReason::InvalidInput);
    assert_eq!(err.stable_code(), "REQ_INVALID_ASN1_VALUE");

    let dg_err = DataGroupValidationError::LengthBelowMinimum {
        field: rmrtd_core::errors::ValidationContext::Dg2Payload,
        minimum: 1,
        actual: 0,
    };
    assert_eq!(dg_err.stable_code(), "DG_LENGTH_BELOW_MINIMUM");

    let wrapped = PassportValidationError::DataGroupValidation {
        group: rmrtd_core::DataGroupId::Dg2,
        source: dg_err,
    };
    assert_eq!(wrapped.stable_code(), "DG_LENGTH_BELOW_MINIMUM");
}

#[test]
fn critical_integrity_errors_are_terminal_security_violations() {
    assert!(ErrorReason::IntegrityHashMismatch.is_terminal_security_violation());
    assert!(ErrorReason::PaceMacFailure.is_terminal_security_violation());
    assert!(!ErrorReason::InvalidInput.is_terminal_security_violation());

    let hash_mismatch = PassportValidationError::Validation(ErrorReason::IntegrityHashMismatch);
    assert!(hash_mismatch.is_terminal_security_violation());

    let pace_mac_failure =
        PassportValidationError::ChallengeVerification(ErrorReason::PaceMacFailure);
    assert!(pace_mac_failure.is_terminal_security_violation());

    let sm_mac_fail =
        PassportValidationError::SecureMessaging(SecureMessagingError::MacVerificationFailed);
    assert!(sm_mac_fail.is_terminal_security_violation());
}
