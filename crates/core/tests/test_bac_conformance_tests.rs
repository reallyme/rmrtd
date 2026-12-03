// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::{BacDeniedError, BacKey, BacKeyError, BacKeySpec, PaceKeyReference, PaceKeySpec};
use sha1::{Digest, Sha1};

#[test]
fn bac_key_enforces_yymmdd_date_lengths() {
    assert!(matches!(
        BacKey::new("L898902C3", "74081", "120415"),
        Err(BacKeyError::InvalidDateOfBirth(ErrorReason::InvalidLength))
    ));
    assert!(matches!(
        BacKey::new("L898902C3", "740812", "12041"),
        Err(BacKeyError::InvalidDateOfExpiry(ErrorReason::InvalidLength))
    ));
}

#[test]
fn bac_key_pads_short_document_numbers() -> Result<(), BacKeyError> {
    let key = BacKey::new("AB12", "740812", "120415")?;
    assert_eq!(key.expose_secret_document_number(), "AB12<<<<<");
    Ok(())
}

#[test]
fn bac_key_derivation_matches_sha1_truncated_seed() -> Result<(), BacKeyError> {
    let key = BacKey::new("L898902C3", "740812", "120415")?;
    let seed = BacKeySpec::key_seed(&key)?;
    assert_eq!(seed.len(), 16);
    assert_eq!(BacKeySpec::algorithm(&key), "BAC");

    let mut hasher = Sha1::new();
    hasher.update(b"L898902C36");
    hasher.update(b"7408122");
    hasher.update(b"1204159");
    let expected = hasher.finalize();
    assert_eq!(seed.as_slice(), &expected[..16]);
    Ok(())
}

#[test]
fn pace_key_can_be_created_from_bac_key_spec() -> Result<(), BacKeyError> {
    let bac_key = BacKey::new("L898902C3", "740812", "120415")?;
    let pace_key = PaceKeySpec::create_mrz_key_from_bac_key_spec(&bac_key)
        .map_err(|_| BacKeyError::DerivationFailed(ErrorReason::InvalidInput))?;

    assert_eq!(pace_key.key_reference(), PaceKeyReference::Mrz);
    assert_eq!(pace_key.key().len(), 20);
    Ok(())
}

#[test]
fn bac_denied_error_retains_only_typed_status_and_reason() {
    let denied = BacDeniedError::new(0x6300, ErrorReason::PolicyViolation);

    assert_eq!(denied.status_word(), 0x6300);
    assert_eq!(denied.reason(), ErrorReason::PolicyViolation);
    assert!(!std::mem::needs_drop::<BacDeniedError>());
}
