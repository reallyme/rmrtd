// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::dg11::validate_dg11;
use rmrtd_core::{
    DataGroupId, DataGroupValidationError, DataGroupValidationResult, parse_data_group,
};
use secrecy::ExposeSecret;

fn tlv(tag: &[u8], value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    let (identifier, width) = rmrtd_core::parsing::ber_tlv::decode_tag_prefix(tag)?;
    if width != tag.len() {
        return Err(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::InvalidText,
        ));
    }
    Ok(rmrtd_core::dg::encoding::encode_lds_envelope(identifier, value)?.to_vec())
}

#[test]
fn parses_dg11_with_swift_field_mapping() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x0E, 0x5F, 0x10, 0x5F, 0x2B])?;
    let full_name = tlv(&[0x5F, 0x0E], b"SMITH<<ALICE")?;
    let personal_number = tlv(&[0x5F, 0x10], b"123456")?;
    let date_of_birth = tlv(&[0x5F, 0x2B], b"19900101")?;

    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&full_name);
    body.extend_from_slice(&personal_number);
    body.extend_from_slice(&date_of_birth);
    let dg11 = tlv(&[0x6B], &body)?;

    let parsed = validate_dg11(&dg11)?;
    assert_eq!(
        parsed
            .expose_secret_full_name()
            .map(|value| value.expose_secret()),
        Some("SMITH<<ALICE")
    );
    assert_eq!(
        parsed
            .expose_secret_personal_number()
            .map(|value| value.expose_secret()),
        Some("123456")
    );
    assert_eq!(
        parsed
            .expose_secret_date_of_birth()
            .map(|value| value.expose_secret()),
        Some("19900101")
    );
    Ok(())
}

#[test]
fn rejects_dg11_without_tag_list_first() -> Result<(), DataGroupValidationError> {
    let first_not_tag_list = tlv(&[0x6B], &tlv(&[0x5F, 0x0E], b"NAME")?)?;
    let result = validate_dg11(&first_not_tag_list);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x5C,
            actual: 0x5F0E
        })
    ));
    Ok(())
}

#[test]
fn accepts_dg11_with_empty_tag_list() -> Result<(), DataGroupValidationError> {
    let tag_list_only = tlv(&[0x6B], &tlv(&[0x5C], &[])?)?;
    let result = validate_dg11(&tag_list_only);
    assert!(result.is_ok());
    Ok(())
}

#[test]
fn rejects_unknown_tag_list_entries() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x7F])?;
    let unknown = tlv(&[0x5F, 0x7F], b"UNKNOWN")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&unknown);
    let dg11 = tlv(&[0x6B], &body)?;

    let parsed = validate_dg11(&dg11);
    assert!(matches!(
        parsed,
        Err(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::UnknownField
        ))
    ));
    Ok(())
}

#[test]
fn parses_a0_other_names_count_list() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x0F])?;

    let count = tlv(&[0x02], &[0x02])?;
    let name1 = tlv(&[0x5F, 0x0F], b"ALIA")?;
    let name2 = tlv(&[0x5F, 0x0F], b"BETA")?;
    let mut a0_payload = Vec::new();
    a0_payload.extend_from_slice(&count);
    a0_payload.extend_from_slice(&name1);
    a0_payload.extend_from_slice(&name2);
    let a0 = tlv(&[0xA0], &a0_payload)?;

    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&a0);
    let dg11 = tlv(&[0x6B], &body)?;

    let parsed = validate_dg11(&dg11)?;
    let names = parsed.expose_secret_other_names().unwrap_or_default();
    assert_eq!(names.len(), 2);
    assert_eq!(names[0].expose_secret(), "ALIA");
    assert_eq!(names[1].expose_secret(), "BETA");
    Ok(())
}

#[test]
fn rejects_trailing_bytes_inside_a0_other_names_payload() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x0F])?;
    let count = tlv(&[0x02], &[0x01])?;
    let name1 = tlv(&[0x5F, 0x0F], b"ALIA")?;
    let trailing = [0x00, 0x00];
    let mut a0_payload = Vec::new();
    a0_payload.extend_from_slice(&count);
    a0_payload.extend_from_slice(&name1);
    a0_payload.extend_from_slice(&trailing);
    let a0 = tlv(&[0xA0], &a0_payload)?;

    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&a0);
    let dg11 = tlv(&[0x6B], &body)?;

    assert_eq!(
        validate_dg11(&dg11).err(),
        Some(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::CountMismatch
        ))
    );
    Ok(())
}

#[test]
fn parses_list_fields_and_full_date_hex_fallback() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(
        &[0x5C],
        &[0x5F, 0x11, 0x5F, 0x42, 0x5F, 0x2B, 0x5F, 0x16, 0x5F, 0x17],
    )?;
    let place = tlv(&[0x5F, 0x11], b"CITY<STATE")?;
    let address = tlv(&[0x5F, 0x42], b"LINE1<LINE2")?;
    let full_date = tlv(&[0x5F, 0x2B], &[0x20, 0x24, 0x01, 0x31])?;
    let proof = tlv(&[0x5F, 0x16], &[0xFF, 0xD8, 0xFF, 0xE0])?;
    let other_td = tlv(&[0x5F, 0x17], b"DOC1<DOC2")?;

    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&place);
    body.extend_from_slice(&address);
    body.extend_from_slice(&full_date);
    body.extend_from_slice(&proof);
    body.extend_from_slice(&other_td);
    let dg11 = tlv(&[0x6B], &body)?;

    let parsed = validate_dg11(&dg11)?;
    assert_eq!(
        parsed
            .expose_secret_place_of_birth()
            .map(|v| v.expose_secret()),
        Some("CITY<STATE")
    );
    assert_eq!(
        parsed.expose_secret_address().map(|v| v.expose_secret()),
        Some("LINE1<LINE2")
    );
    assert_eq!(
        parsed
            .expose_secret_date_of_birth()
            .map(|v| v.expose_secret()),
        Some("20240131")
    );
    assert_eq!(
        parsed
            .expose_secret_proof_of_citizenship()
            .map(|v| v.as_slice().to_vec()),
        Some(vec![0xFF, 0xD8, 0xFF, 0xE0])
    );
    assert_eq!(
        parsed.expose_secret_td_numbers().map(|v| v.expose_secret()),
        Some("DOC1<DOC2")
    );
    Ok(())
}

#[test]
fn rejects_trailing_data_after_tag_list_fields() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x0E])?;
    let full_name = tlv(&[0x5F, 0x0E], b"ALICE")?;
    let trailing_unknown = tlv(&[0x5F, 0x7F], b"IGNORED_TRAILING")?;

    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&full_name);
    body.extend_from_slice(&trailing_unknown);
    let dg11 = tlv(&[0x6B], &body)?;

    assert_eq!(
        validate_dg11(&dg11).err(),
        Some(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::FieldCount
        ))
    );
    Ok(())
}

#[test]
fn parser_dispatches_dg11_validator() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x0E])?;
    let full_name = tlv(&[0x5F, 0x0E], b"EXAMPLE<<BOB")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&full_name);
    let dg11 = tlv(&[0x6B], &body)?;

    let parsed = parse_data_group(&dg11)?;
    assert_eq!(parsed.kind, DataGroupId::Dg11);
    match parsed.result {
        DataGroupValidationResult::Dg11(result) => {
            assert_eq!(
                result
                    .expose_secret_full_name()
                    .map(|value| value.expose_secret()),
                Some("EXAMPLE<<BOB")
            );
        }
        _ => {
            return Err(DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::ExpectedDg11ParseResult,
            ));
        }
    }
    Ok(())
}
