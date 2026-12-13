// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::dg12::validate_dg12;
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
fn parses_dg12_with_swift_field_mapping_and_date_decoding() -> Result<(), DataGroupValidationError>
{
    let tag_list = tlv(
        &[0x5C],
        &[
            0x5F, 0x19, 0x5F, 0x26, 0x5F, 0x1B, 0x5F, 0x1C, 0x5F, 0x1D, 0x5F, 0x1E, 0x5F, 0x55,
            0x5F, 0x56,
        ],
    )?;
    let issuing_authority = tlv(&[0x5F, 0x19], b"MINISTRY")?;
    let date_of_issue_bcd = tlv(&[0x5F, 0x26], &[0x20, 0x24, 0x01, 0x31])?;
    let endorsements = tlv(&[0x5F, 0x1B], b"NONE")?;
    let tax = tlv(&[0x5F, 0x1C], b"N/A")?;
    let front_image = tlv(&[0x5F, 0x1D], &[0x01, 0x02, 0x03])?;
    let rear_image = tlv(&[0x5F, 0x1E], &[0x04, 0x05])?;
    let personalization_time = tlv(&[0x5F, 0x55], b"20240201123000")?;
    let serial = tlv(&[0x5F, 0x56], b"SER123")?;

    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&issuing_authority);
    body.extend_from_slice(&date_of_issue_bcd);
    body.extend_from_slice(&endorsements);
    body.extend_from_slice(&tax);
    body.extend_from_slice(&front_image);
    body.extend_from_slice(&rear_image);
    body.extend_from_slice(&personalization_time);
    body.extend_from_slice(&serial);
    let dg12 = tlv(&[0x6C], &body)?;

    let parsed = validate_dg12(&dg12)?;
    assert_eq!(
        parsed
            .expose_secret_issuing_authority()
            .map(|value| value.expose_secret()),
        Some("MINISTRY")
    );
    assert_eq!(
        parsed
            .expose_secret_date_of_issue()
            .map(|value| value.expose_secret()),
        Some("20240131")
    );
    assert_eq!(
        parsed
            .expose_secret_endorsements_or_observations()
            .map(|value| value.expose_secret()),
        Some("NONE")
    );
    assert_eq!(
        parsed
            .expose_secret_tax_or_exit_requirements()
            .map(|value| value.expose_secret()),
        Some("N/A")
    );
    assert_eq!(
        parsed
            .expose_secret_front_image()
            .map(|value| value.as_slice()),
        Some(&[0x01_u8, 0x02, 0x03][..])
    );
    assert_eq!(
        parsed
            .expose_secret_rear_image()
            .map(|value| value.as_slice()),
        Some(&[0x04_u8, 0x05][..])
    );
    assert_eq!(
        parsed
            .expose_secret_personalization_time()
            .map(|value| value.expose_secret()),
        Some("20240201123000")
    );
    assert_eq!(
        parsed
            .expose_secret_personalization_device_serial_nr()
            .map(|value| value.expose_secret()),
        Some("SER123")
    );
    assert!(parsed.expose_secret_other_persons_details().is_none());
    Ok(())
}

#[test]
fn rejects_issue_date_without_exact_ascii_or_bcd_width() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x26])?;
    let date_ascii = tlv(&[0x5F, 0x26], b"2024-01-31")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&date_ascii);
    let dg12 = tlv(&[0x6C], &body)?;

    assert_eq!(
        validate_dg12(&dg12).err(),
        Some(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::InvalidDate
        ))
    );
    Ok(())
}

#[test]
fn accepts_dg12_with_empty_tag_list() -> Result<(), DataGroupValidationError> {
    let dg12 = tlv(&[0x6C], &tlv(&[0x5C], &[])?)?;
    let result = validate_dg12(&dg12);
    assert!(result.is_ok());
    Ok(())
}

#[test]
fn parser_dispatches_dg12_validator() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x19])?;
    let issuing = tlv(&[0x5F, 0x19], b"ISSUER")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&issuing);
    let dg12 = tlv(&[0x6C], &body)?;

    let parsed = parse_data_group(&dg12)?;
    assert_eq!(parsed.kind, DataGroupId::Dg12);
    match parsed.result {
        DataGroupValidationResult::Dg12(result) => {
            assert_eq!(
                result
                    .expose_secret_issuing_authority()
                    .map(|value| value.expose_secret()),
                Some("ISSUER")
            );
        }
        _ => {
            return Err(DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::ExpectedDg12ParseResult,
            ));
        }
    }
    Ok(())
}

#[test]
fn parses_other_person_names_from_a0_count_list() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x1A])?;
    let count = tlv(&[0x02], &[0x02])?;
    let name1 = tlv(&[0x5F, 0x1A], b"ALPHA")?;
    let name2 = tlv(&[0x5F, 0x1A], b"BETA")?;
    let mut inner = Vec::new();
    inner.extend_from_slice(&count);
    inner.extend_from_slice(&name1);
    inner.extend_from_slice(&name2);
    let a0 = tlv(&[0xA0], &inner)?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&a0);
    let dg12 = tlv(&[0x6C], &body)?;

    let parsed = validate_dg12(&dg12)?;
    let names = parsed
        .expose_secret_names_of_other_persons()
        .unwrap_or_default();
    assert_eq!(names.len(), 2);
    assert_eq!(names[0].expose_secret(), "ALPHA");
    assert_eq!(names[1].expose_secret(), "BETA");
    assert_eq!(
        parsed
            .expose_secret_other_persons_details()
            .map(|v| v.expose_secret()),
        Some("ALPHA<BETA")
    );
    Ok(())
}

#[test]
fn rejects_unknown_tag_list_entries() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x7F])?;
    let unknown = tlv(&[0x5F, 0x7F], b"UNKNOWN")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&unknown);
    let dg12 = tlv(&[0x6C], &body)?;

    let parsed = validate_dg12(&dg12);
    assert!(matches!(
        parsed,
        Err(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::UnknownField
        ))
    ));
    Ok(())
}

#[test]
fn rejects_direct_other_person_name_without_container() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x1A])?;
    let name = tlv(&[0x5F, 0x1A], b"LEGACY")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&name);
    let dg12 = tlv(&[0x6C], &body)?;

    assert_eq!(
        validate_dg12(&dg12).err(),
        Some(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::NameContainerRequired
        ))
    );
    Ok(())
}

#[test]
fn rejects_trailing_data_after_tag_list_fields() -> Result<(), DataGroupValidationError> {
    let tag_list = tlv(&[0x5C], &[0x5F, 0x19])?;
    let issuing = tlv(&[0x5F, 0x19], b"ISSUER")?;
    let trailing_unknown = tlv(&[0x5F, 0x7F], b"IGNORED_TRAILING")?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&issuing);
    body.extend_from_slice(&trailing_unknown);
    let dg12 = tlv(&[0x6C], &body)?;

    assert_eq!(
        validate_dg12(&dg12).err(),
        Some(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::FieldCount
        ))
    );
    Ok(())
}

#[test]
fn rejects_trailing_bytes_inside_a0_other_persons_payload() -> Result<(), DataGroupValidationError>
{
    let tag_list = tlv(&[0x5C], &[0x5F, 0x1A])?;
    let count = tlv(&[0x02], &[0x01])?;
    let name1 = tlv(&[0x5F, 0x1A], b"ALPHA")?;
    let trailing = [0x00, 0x00];
    let mut inner = Vec::new();
    inner.extend_from_slice(&count);
    inner.extend_from_slice(&name1);
    inner.extend_from_slice(&trailing);
    let a0 = tlv(&[0xA0], &inner)?;
    let mut body = Vec::new();
    body.extend_from_slice(&tag_list);
    body.extend_from_slice(&a0);
    let dg12 = tlv(&[0x6C], &body)?;

    assert_eq!(
        validate_dg12(&dg12).err(),
        Some(DataGroupValidationError::Details(
            rmrtd_core::errors::DetailErrorReason::CountMismatch
        ))
    );
    Ok(())
}
