// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::LdsErrorReason;
use rmrtd_core::{
    ComValidation, DataGroupId, DataGroupValidationError, DataGroupValidationResult,
    parse_data_group, validate_com,
};

fn encode_len(len: usize) -> Vec<u8> {
    if len <= 0x7F {
        return vec![len as u8];
    }

    let mut bytes = Vec::new();
    let mut value = len;
    while value > 0 {
        bytes.push((value & 0xFF) as u8);
        value >>= 8;
    }
    bytes.reverse();

    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(0x80 | (bytes.len() as u8));
    out.extend_from_slice(&bytes);
    out
}

fn tlv(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if tag <= 0xFF {
        out.push(tag as u8);
    } else {
        out.push(((tag >> 8) & 0xFF) as u8);
        out.push((tag & 0xFF) as u8);
    }
    out.extend_from_slice(&encode_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn build_com(lds_version: &[u8], unicode_version: &[u8], tags: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0x5F01, lds_version));
    body.extend_from_slice(&tlv(0x5F36, unicode_version));
    body.extend_from_slice(&tlv(0x5C, tags));

    tlv(0x60, &body)
}

#[test]
fn parses_com_metadata() -> Result<(), DataGroupValidationError> {
    let com = build_com(b"0107", b"060000", &[0x61, 0x75, 0x6B]);
    let parsed: ComValidation = validate_com(&com)?;

    assert_eq!(parsed.version().to_string(), "1.7");
    assert_eq!(parsed.unicode_version().to_string(), "6.0.0");
    assert_eq!(parsed.data_group_tags_raw(), vec![0x61, 0x75, 0x6B]);
    assert_eq!(
        parsed
            .data_groups_present()
            .map(|id| id.name())
            .collect::<Vec<_>>(),
        vec!["DG1", "DG2", "DG11"]
    );
    Ok(())
}

#[test]
fn parser_dispatches_common_to_com_validator() -> Result<(), DataGroupValidationError> {
    let com = build_com(b"0108", b"070001", &[0x61, 0x6F]);
    let parsed = parse_data_group(&com)?;
    assert_eq!(parsed.kind, DataGroupId::Com);
    assert!(matches!(
        parsed.result,
        DataGroupValidationResult::Com(ComValidation { .. })
    ));
    Ok(())
}

#[test]
fn rejects_invalid_lds_version_ascii_content() {
    let com = build_com(b"AB07", b"060000", &[0x61]);
    let result = validate_com(&com);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::Lds(LdsErrorReason::VersionDigit))
    ));
}

#[test]
fn rejects_invalid_unicode_version_length() {
    let com = build_com(b"0107", b"12345", &[0x61]);
    let result = validate_com(&com);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::Lds(LdsErrorReason::VersionLength))
    ));
}

#[test]
fn rejects_invalid_tag_order() {
    // Swap first two fields: 5F36 appears before 5F01.
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0x5F36, b"060000"));
    body.extend_from_slice(&tlv(0x5F01, b"0107"));
    body.extend_from_slice(&tlv(0x5C, &[0x61]));
    let com = tlv(0x60, &body);

    let result = validate_com(&com);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x5F01,
            actual: 0x5F36
        })
    ));
}

#[test]
fn rejects_com_when_data_group_tag_list_exceeds_limit() {
    let oversized_tags = vec![0x61_u8; 65];
    let com = build_com(b"0107", b"060000", &oversized_tags);
    let result = validate_com(&com);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::Lds(
            LdsErrorReason::InventoryTooLarge
        ))
    ));
}
