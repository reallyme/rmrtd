// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::DataGroupValidationError;
use rmrtd_core::dg::dg1::{MrzDocumentType, validate_dg1};
use rmrtd_core::dg::mrz_info::check_digit;
use secrecy::ExposeSecret;

fn encode_length(len: usize) -> Vec<u8> {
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

fn build_dg1(mrz: &[u8]) -> Vec<u8> {
    let mut child = vec![0x5F, 0x1F];
    child.extend_from_slice(&encode_length(mrz.len()));
    child.extend_from_slice(mrz);

    let mut root = vec![0x61];
    root.extend_from_slice(&encode_length(child.len()));
    root.extend_from_slice(&child);
    root
}

fn build_dg1_with_prefix_child(mrz: &[u8], prefix_tag: [u8; 2], prefix_value: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(2 + 4 + prefix_value.len());
    prefix.extend_from_slice(&prefix_tag);
    prefix.extend_from_slice(&encode_length(prefix_value.len()));
    prefix.extend_from_slice(prefix_value);

    let mut mrz_child = vec![0x5F, 0x1F];
    mrz_child.extend_from_slice(&encode_length(mrz.len()));
    mrz_child.extend_from_slice(mrz);

    let mut body = Vec::with_capacity(prefix.len() + mrz_child.len());
    body.extend_from_slice(&prefix);
    body.extend_from_slice(&mrz_child);

    let mut root = vec![0x61];
    root.extend_from_slice(&encode_length(body.len()));
    root.extend_from_slice(&body);
    root
}

fn set_td1_check_digits(mrz: &mut [u8]) -> Result<(), DataGroupValidationError> {
    mrz[14] = check_digit(&mrz[5..14], false)?;
    mrz[36] = check_digit(&mrz[30..36], false)?;
    mrz[44] = check_digit(&mrz[38..44], false)?;

    let mut composite = Vec::with_capacity(40);
    composite.extend_from_slice(&mrz[5..14]);
    composite.push(mrz[14]);
    composite.extend_from_slice(&mrz[15..30]);
    composite.extend_from_slice(&mrz[30..36]);
    composite.push(mrz[36]);
    composite.extend_from_slice(&mrz[38..44]);
    composite.push(mrz[44]);
    composite.extend_from_slice(&mrz[48..59]);
    mrz[59] = check_digit(&composite, false)?;
    Ok(())
}

fn set_td2_check_digits(mrz: &mut [u8]) -> Result<(), DataGroupValidationError> {
    mrz[45] = check_digit(&mrz[36..45], false)?;
    mrz[55] = check_digit(&mrz[49..55], false)?;
    mrz[63] = check_digit(&mrz[57..63], false)?;

    let mut composite = Vec::with_capacity(32);
    composite.extend_from_slice(&mrz[36..45]);
    composite.push(mrz[45]);
    composite.extend_from_slice(&mrz[49..55]);
    composite.push(mrz[55]);
    composite.extend_from_slice(&mrz[57..63]);
    composite.push(mrz[63]);
    composite.extend_from_slice(&mrz[64..71]);
    mrz[71] = check_digit(&composite, false)?;
    Ok(())
}

fn set_td3_style_check_digits(mrz: &mut [u8]) -> Result<(), DataGroupValidationError> {
    mrz[53] = check_digit(&mrz[44..53], false)?;
    mrz[63] = check_digit(&mrz[57..63], false)?;
    mrz[71] = check_digit(&mrz[65..71], false)?;
    mrz[86] = check_digit(&mrz[72..86], true)?;

    let mut composite = Vec::with_capacity(40);
    composite.extend_from_slice(&mrz[44..53]);
    composite.push(mrz[53]);
    composite.extend_from_slice(&mrz[57..63]);
    composite.push(mrz[63]);
    composite.extend_from_slice(&mrz[65..71]);
    composite.push(mrz[71]);
    composite.extend_from_slice(&mrz[72..86]);
    composite.push(mrz[86]);
    mrz[87] = check_digit(&composite, false)?;
    Ok(())
}

#[test]
fn parses_td1_fields_with_swift_key_mapping() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 90];
    mrz[0..2].copy_from_slice(b"I<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..14].copy_from_slice(b"D23145890");
    mrz[15..30].copy_from_slice(b"ABCD1234567890<");
    mrz[30..36].copy_from_slice(b"740812");
    mrz[37] = b'M';
    mrz[38..44].copy_from_slice(b"120415");
    mrz[45..48].copy_from_slice(b"UTO");
    mrz[48..59].copy_from_slice(b"EXTRAFIELD<");
    mrz[60..90].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<");
    set_td1_check_digits(&mut mrz)?;

    let dg1 = build_dg1(&mrz);
    let parsed = validate_dg1(&dg1)?;
    let mrz_string = std::str::from_utf8(&mrz).map(str::to_string).map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::InvalidUtf8InTd1Mrz,
        )
    })?;

    assert_eq!(parsed.document_type(), MrzDocumentType::Td1);
    assert_eq!(parsed.mrz_length(), 90);
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5F03")
            .map(|value| value.expose_secret()),
        Some("I<")
    );
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5F28")
            .map(|value| value.expose_secret()),
        Some("UTO")
    );
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5A")
            .map(|value| value.expose_secret()),
        Some("D23145890")
    );
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("53")
            .map(|value| value.expose_secret()),
        Some("ABCD1234567890<EXTRAFIELD<")
    );
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5F1F")
            .map(|value| value.expose_secret()),
        Some(mrz_string.as_str())
    );
    Ok(())
}

#[test]
fn parses_td2_fields_with_swift_key_mapping() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 72];
    mrz[0..2].copy_from_slice(b"I<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..25].copy_from_slice(b"ERIKSSON<<ANNA<MARIA");
    mrz[36..45].copy_from_slice(b"L898902C3");
    mrz[46..49].copy_from_slice(b"UTO");
    mrz[49..55].copy_from_slice(b"740812");
    mrz[56] = b'F';
    mrz[57..63].copy_from_slice(b"120415");
    mrz[64..71].copy_from_slice(b"ZE18422");
    set_td2_check_digits(&mut mrz)?;

    let dg1 = build_dg1(&mrz);
    let parsed = validate_dg1(&dg1)?;
    let names = std::str::from_utf8(&mrz[5..36])
        .map(str::to_string)
        .map_err(|_| {
            DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::InvalidUtf8InTd2Names,
            )
        })?;
    let composite_digit = std::str::from_utf8(&mrz[71..72])
        .map(str::to_string)
        .map_err(|_| {
            DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::InvalidUtf8InTd2Composite,
            )
        })?;

    assert_eq!(parsed.document_type(), MrzDocumentType::Td2);
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5B")
            .map(|value| value.expose_secret()),
        Some(names.as_str())
    );
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5F07")
            .map(|value| value.expose_secret()),
        Some(composite_digit.as_str())
    );
    Ok(())
}

#[test]
fn parses_other_fields_with_swift_key_mapping() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"P<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..14].copy_from_slice(b"DOE<<JOHN");
    mrz[44..53].copy_from_slice(b"X12345678");
    mrz[54..57].copy_from_slice(b"UTO");
    mrz[57..63].copy_from_slice(b"760101");
    mrz[64] = b'M';
    mrz[65..71].copy_from_slice(b"300101");
    mrz[72..86].copy_from_slice(b"ABCDEFGHIJKLMN");
    set_td3_style_check_digits(&mut mrz)?;

    let dg1 = build_dg1(&mrz);
    let parsed = validate_dg1(&dg1)?;
    let personal_digit = std::str::from_utf8(&mrz[86..87])
        .map(str::to_string)
        .map_err(|_| {
            DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::InvalidUtf8InOtherPersonal,
            )
        })?;
    let composite_digit = std::str::from_utf8(&mrz[87..88])
        .map(str::to_string)
        .map_err(|_| {
            DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::InvalidUtf8InOtherComposite,
            )
        })?;

    assert_eq!(parsed.document_type(), MrzDocumentType::Td3);
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5F02")
            .map(|value| value.expose_secret()),
        Some(personal_digit.as_str())
    );
    assert_eq!(
        parsed
            .expose_secret_elements()
            .get("5F07")
            .map(|value| value.expose_secret()),
        Some(composite_digit.as_str())
    );
    Ok(())
}

#[test]
fn rejects_invalid_child_tag() {
    let mut bad = vec![0x61, 0x04, 0x5F, 0x20, 0x01, b'A'];
    // keep payload structurally valid but with missing MRZ tag
    let result = validate_dg1(&bad);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x5F1F,
            actual: 0x5F20
        })
    ));
    bad.clear();
}

#[test]
fn rejects_dg1_when_mrz_tag_is_not_first_child() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"P<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..44].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<");
    mrz[44..53].copy_from_slice(b"L898902C3");
    mrz[53] = b'6';
    mrz[54..57].copy_from_slice(b"UTO");
    mrz[57..63].copy_from_slice(b"740812");
    mrz[63] = b'2';
    mrz[64] = b'F';
    mrz[65..71].copy_from_slice(b"120415");
    mrz[71] = b'9';
    mrz[72..86].copy_from_slice(b"ZE184226B<<<<<");
    mrz[86] = b'1';
    mrz[87] = b'0';

    let dg1 = build_dg1_with_prefix_child(&mrz, [0x5F, 0x20], b"A");
    assert_eq!(
        validate_dg1(&dg1).err(),
        Some(DataGroupValidationError::UnexpectedTag {
            expected: 0x5F1F,
            actual: 0x5F20
        })
    );
    Ok(())
}

#[test]
fn rejects_unknown_mrz_length_bucket() {
    let mrz = vec![b'<'; 87];
    let dg1 = build_dg1(&mrz);
    let result = validate_dg1(&dg1);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::Dg1MrzLength
        ))
    ));
}
