// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{DataGroupBuffer, DataGroupId, DataGroupValidationError, PassportValidationError};
use sha2::{Digest, Sha256};

#[test]
fn initializes_datagroup_buffer_with_raw_and_body() -> Result<(), DataGroupValidationError> {
    let raw = [0x61_u8, 0x06, 0x5F, 0x1F, 0x03, b'A', b'B', b'C'];
    let buffer = DataGroupBuffer::new(&raw)?;

    assert_eq!(buffer.raw(), &raw);
    assert_eq!(buffer.body(), &[0x5F, 0x1F, 0x03, b'A', b'B', b'C']);
    Ok(())
}

#[test]
fn get_next_tag_length_and_value_follow_swift_cursor_behavior()
-> Result<(), DataGroupValidationError> {
    let raw = [0x61_u8, 0x06, 0x5F, 0x1F, 0x03, b'A', b'B', b'C'];
    let mut buffer = DataGroupBuffer::new(&raw)?;

    let tag = buffer.get_next_tag()?;
    assert_eq!(tag, 0x5F1F);

    let value = buffer.get_next_value()?;
    assert_eq!(value.as_slice(), b"ABC");
    Ok(())
}

#[test]
fn get_next_tag_rejects_when_cursor_out_of_bounds() -> Result<(), DataGroupValidationError> {
    let raw = [0x61_u8, 0x00];
    let mut buffer = DataGroupBuffer::new(&raw)?;
    assert!(matches!(
        buffer.get_next_tag(),
        Err(DataGroupValidationError::TagNotValid)
    ));
    Ok(())
}

#[test]
fn get_next_value_rejects_overlong_value_length() -> Result<(), DataGroupValidationError> {
    let raw = [0x61_u8, 0x03, 0x5F, 0x1F, 0x05];
    let mut buffer = DataGroupBuffer::new(&raw)?;
    let _ = buffer.get_next_tag()?;

    let result = buffer.get_next_value();
    assert!(matches!(
        result,
        Err(DataGroupValidationError::BerTlv(
            rmrtd_core::errors::BerTlvErrorReason::TruncatedValue
        ))
    ));
    Ok(())
}

#[test]
fn redundant_ber_length_still_requires_the_complete_value() {
    let raw = [0x61_u8, 0x83, 0x00, 0x00, 0x10];
    let result = DataGroupBuffer::new(&raw);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::BerTlv(
            rmrtd_core::errors::BerTlvErrorReason::TruncatedValue
        ))
    ));
}

#[test]
fn hash_uses_complete_raw_datagroup_bytes() -> Result<(), PassportValidationError> {
    let canonical = [0x61_u8, 0x06, 0x5F, 0x1F, 0x03, b'A', b'B', b'C'];
    for raw in [
        canonical.as_slice(),
        &[0x61, 0x81, 0x06, 0x5f, 0x1f, 3, b'A', b'B', b'C'][..],
        &[0x61, 0x82, 0, 0x06, 0x5f, 0x1f, 3, b'A', b'B', b'C'][..],
    ] {
        let buffer = DataGroupBuffer::new(raw).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Unknown,
                source,
            }
        })?;
        let digest = buffer.hash("SHA256")?;
        assert_eq!(digest.as_slice(), Sha256::digest(raw).as_slice());
        assert_ne!(digest.as_slice(), Sha256::digest(buffer.body()).as_slice());
        if raw.len() != canonical.len() {
            assert_ne!(digest.as_slice(), Sha256::digest(canonical).as_slice());
        }
    }
    Ok(())
}

#[test]
fn hash_rejects_unsupported_algorithm() -> Result<(), PassportValidationError> {
    let raw = [0x61_u8, 0x00];
    let buffer = DataGroupBuffer::new(&raw).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Unknown,
            source,
        }
    })?;
    let result = buffer.hash("MD5");
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidHashAlgorithmSpecified(_))
    ));
    Ok(())
}

#[test]
fn verify_tag_helpers_match_swift_semantics() {
    assert!(DataGroupBuffer::verify_tag_equals(0x5F1F, 0x5F1F).is_ok());
    assert!(DataGroupBuffer::verify_tag_one_of(0x7F2E, &[0x5F2E, 0x7F2E]).is_ok());

    let mismatch = DataGroupBuffer::verify_tag_equals(0x02, 0x5F1F);
    assert!(matches!(
        mismatch,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x5F1F,
            actual: 0x02
        })
    ));

    let one_of_mismatch = DataGroupBuffer::verify_tag_one_of(0x01, &[0x02, 0x03]);
    assert!(matches!(
        one_of_mismatch,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x02,
            actual: 0x01
        })
    ));
}
