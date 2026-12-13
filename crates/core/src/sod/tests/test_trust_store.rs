// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::CscaTrustStore;
use crate::errors::{ErrorReason, PassportValidationError};
use std::ffi::OsStr;

#[test]
fn missing_file_returns_typed_missing_error() {
    let missing = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("does_not_exist_master_list.pem");

    let result = CscaTrustStore::load_from_pem_file(&missing);
    assert!(matches!(
        result,
        Err(PassportValidationError::TrustStoreMissing { .. })
    ));
}

#[test]
fn directory_path_returns_io_error() -> Result<(), PassportValidationError> {
    let temp = tempfile::tempdir().map_err(|_| PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::TestSetup,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let result = CscaTrustStore::load_from_pem_file(temp.path());
    assert!(matches!(
        result,
        Err(PassportValidationError::TrustStoreIo { .. })
    ));
    Ok(())
}

#[test]
fn configured_loader_uses_the_supplied_override() -> Result<(), PassportValidationError> {
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_cert.pem");
    let configured = fixture.to_str().ok_or(PassportValidationError::Validation(
        ErrorReason::InvalidInput,
    ))?;
    let resolved = CscaTrustStore::resolve_master_list_path(Some(OsStr::new(configured)))?;
    assert_eq!(resolved, fixture);
    let store = CscaTrustStore::load_from_pem_file(&resolved)?;
    assert!(!store.is_empty());
    Ok(())
}

#[test]
fn default_requires_explicit_absolute_configuration() {
    for value in [None, Some(OsStr::new(""))] {
        assert!(matches!(
            CscaTrustStore::resolve_master_list_path(value),
            Err(PassportValidationError::TrustStoreParse(
                ErrorReason::MissingData
            ))
        ));
    }
    for value in [
        " ",
        "config/trust.pem",
        "./masterList.pem",
        "../masterList.pem",
    ] {
        assert!(matches!(
            CscaTrustStore::resolve_master_list_path(Some(OsStr::new(value))),
            Err(PassportValidationError::TrustStoreParse(
                ErrorReason::PolicyViolation
            ))
        ));
    }
}
