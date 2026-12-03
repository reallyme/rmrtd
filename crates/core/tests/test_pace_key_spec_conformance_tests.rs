// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::{
    PaceKeyReference, PaceKeySpec, PaceKeySpecError, PaceProtocolError, PaceSecretKeyAlgorithm,
    PaceSecretKeySpec,
};
use sha1::{Digest, Sha1};

#[test]
fn pace_key_spec_supports_reference_types_and_algorithm() -> Result<(), PaceKeySpecError> {
    let mrz = PaceKeySpec::create_mrz_key_from_seed(&[0x11; 20])?;
    assert_eq!(mrz.algorithm(), "PACE");
    assert_eq!(mrz.key_reference(), PaceKeyReference::Mrz);
    assert_eq!(mrz.key().len(), 20);

    let can = PaceKeySpec::create_can_key("123456")?;
    assert_eq!(can.key_reference(), PaceKeyReference::Can);
    assert_eq!(can.key(), b"123456");

    let pin = PaceKeySpec::create_pin_key("000000")?;
    assert_eq!(pin.key_reference(), PaceKeyReference::Pin);

    let puk = PaceKeySpec::create_puk_key("12345678")?;
    assert_eq!(puk.key_reference(), PaceKeyReference::Puk);
    Ok(())
}

#[test]
fn pace_key_spec_can_build_mrz_key_seed_from_mrz_fields() -> Result<(), PaceKeySpecError> {
    let spec = PaceKeySpec::create_mrz_key("L898902C3", "740812", "120415")?;
    assert_eq!(spec.key_reference(), PaceKeyReference::Mrz);
    assert_eq!(spec.key().len(), 20);

    let mut hasher = Sha1::new();
    hasher.update(b"L898902C36");
    hasher.update(b"7408122");
    hasher.update(b"1204159");
    let expected = hasher.finalize();
    assert_eq!(spec.key(), &expected.to_vec());
    Ok(())
}

#[test]
fn pace_key_spec_mrz_constructor_applies_document_number_fixup() -> Result<(), PaceKeySpecError> {
    let fixed = PaceKeySpec::create_mrz_key("AB123<<<", "010101", "260101")?;
    let already_fixed = PaceKeySpec::create_mrz_key("AB123<<<<", "010101", "260101")?;
    assert_eq!(fixed.key(), already_fixed.key());
    Ok(())
}

#[test]
fn pace_key_spec_rejects_invalid_inputs_with_typed_errors() {
    assert!(matches!(
        PaceKeySpec::new(&[], PaceKeyReference::Can),
        Err(PaceKeySpecError::InvalidKeyMaterial(_))
    ));
    assert!(matches!(
        PaceKeyReference::try_from(0xFF),
        Err(PaceKeySpecError::InvalidKeyReference(_))
    ));
}

#[test]
fn pace_secret_key_spec_supports_range_constructor() -> Result<(), PaceKeySpecError> {
    let source = [0xAA; 20];
    let key = PaceSecretKeySpec::new_with_range(
        &source,
        1,
        16,
        PaceSecretKeyAlgorithm::Aes,
        PaceKeyReference::Can,
    )?;
    assert_eq!(key.algorithm(), PaceSecretKeyAlgorithm::Aes);
    assert_eq!(key.key_reference(), PaceKeyReference::Can);
    assert_eq!(key.key(), &[0xAA; 16]);
    Ok(())
}

#[test]
fn pace_protocol_error_carries_step_and_status_word() {
    let no_sw = PaceProtocolError::with_step(3, ErrorReason::CryptoOperationFailed);
    assert_eq!(no_sw.step(), 3);
    assert_eq!(no_sw.status_word(), None);
    assert_eq!(no_sw.reason(), ErrorReason::CryptoOperationFailed);

    let with_sw = PaceProtocolError::with_status_word(4, 0x6982, ErrorReason::PolicyViolation);
    assert_eq!(with_sw.step(), 4);
    assert_eq!(with_sw.status_word(), Some(0x6982));
    assert_eq!(with_sw.reason(), ErrorReason::PolicyViolation);
}
