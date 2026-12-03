// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{check_digit, decode_mrz_digit, parse_mrz};
use crate::errors::DataGroupValidationError;

#[test]
fn decode_mrz_digit_supports_upper_and_lower_alpha_range() -> Result<(), DataGroupValidationError> {
    assert_eq!(decode_mrz_digit(b'a')?, 10);
    assert_eq!(decode_mrz_digit(b'A')?, 10);
    assert_eq!(decode_mrz_digit(b'p')?, 25);
    assert_eq!(decode_mrz_digit(b'P')?, 25);
    assert_eq!(decode_mrz_digit(b'z')?, 35);
    assert_eq!(decode_mrz_digit(b'Z')?, 35);
    Ok(())
}

#[test]
fn decode_mrz_digit_rejects_out_of_profile_bytes() {
    let result = decode_mrz_digit(b'_');
    assert!(matches!(
        result,
        Err(DataGroupValidationError::InvalidContent(
            crate::errors::ValidationContext::Dg1MrzCharacter
        ))
    ));
}

#[test]
fn check_digit_matches_icao_examples() -> Result<(), DataGroupValidationError> {
    // ICAO Doc 9303 common example: L898902C3 -> check digit 6.
    assert_eq!(check_digit(b"L898902C3", false)?, b'6');
    assert_eq!(check_digit(b"740812", false)?, b'2');
    assert_eq!(check_digit(b"120415", false)?, b'9');
    Ok(())
}

#[test]
fn check_digit_can_prefer_filler_over_zero() -> Result<(), DataGroupValidationError> {
    assert_eq!(check_digit(b"<<<<<<<<<<<<<<", true)?, b'<');
    Ok(())
}

#[test]
fn parse_mrz_accepts_td3_with_valid_check_digits() -> Result<(), DataGroupValidationError> {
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
    let parsed = parse_mrz(&mrz)?;
    assert_eq!(parsed.document_type(), super::MrzDocumentType::Td3);
    Ok(())
}

#[test]
fn parse_mrz_accepts_mrvb_with_valid_check_digits() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 72];
    mrz[0..2].copy_from_slice(b"V<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..36].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<<");
    mrz[36..45].copy_from_slice(b"L898902C3");
    mrz[45] = b'6';
    mrz[46..49].copy_from_slice(b"UTO");
    mrz[49..55].copy_from_slice(b"740812");
    mrz[55] = b'2';
    mrz[56] = b'F';
    mrz[57..63].copy_from_slice(b"120415");
    mrz[63] = b'9';
    mrz[64..72].copy_from_slice(b"ABCD1234");
    let parsed = parse_mrz(&mrz)?;
    assert_eq!(parsed.document_type(), super::MrzDocumentType::Mrvb);
    Ok(())
}

#[test]
fn parse_mrz_accepts_mrva_with_valid_check_digits() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"V<");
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
    mrz[72..88].copy_from_slice(b"ABCD1234EFGH5678");
    let parsed = parse_mrz(&mrz)?;
    assert_eq!(parsed.document_type(), super::MrzDocumentType::Mrva);
    Ok(())
}

#[test]
fn parse_mrz_rejects_invalid_document_code_for_td3_style() {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"I<");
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
    let result = parse_mrz(&mrz);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::InvalidContent(
            crate::errors::ValidationContext::Dg1MrzDocumentCode
        ))
    ));
}

#[test]
fn parse_mrz_rejects_invalid_td3_document_number_check_digit() {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"P<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..44].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<");
    mrz[44..53].copy_from_slice(b"L898902C3");
    mrz[53] = b'7';
    mrz[54..57].copy_from_slice(b"UTO");
    mrz[57..63].copy_from_slice(b"740812");
    mrz[63] = b'2';
    mrz[64] = b'F';
    mrz[65..71].copy_from_slice(b"120415");
    mrz[71] = b'9';
    mrz[72..86].copy_from_slice(b"ZE184226B<<<<<");
    mrz[86] = b'1';
    mrz[87] = b'0';
    let result = parse_mrz(&mrz);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::InvalidContent(
            crate::errors::ValidationContext::Dg1Td3DocumentNumberCheckDigit
        ))
    ));
}

#[test]
fn parse_mrz_accepts_td1_extended_document_number() -> Result<(), DataGroupValidationError> {
    let mut mrz = vec![b'<'; 90];
    mrz[0..2].copy_from_slice(b"I<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..14].copy_from_slice(b"D23145890");
    mrz[14] = b'<';
    let remainder = b"123456";
    let mut full_document_number = Vec::with_capacity(15);
    full_document_number.extend_from_slice(&mrz[5..14]);
    full_document_number.extend_from_slice(remainder);
    let extended_check_digit = check_digit(&full_document_number, false)?;
    let mut optional_data_1 = vec![b'<'; 15];
    optional_data_1[..remainder.len()].copy_from_slice(remainder);
    optional_data_1[remainder.len()] = extended_check_digit;
    optional_data_1[remainder.len() + 1] = b'<';
    mrz[15..30].copy_from_slice(&optional_data_1);
    mrz[30..36].copy_from_slice(b"740812");
    mrz[36] = b'2';
    mrz[37] = b'M';
    mrz[38..44].copy_from_slice(b"120415");
    mrz[44] = b'9';
    mrz[45..48].copy_from_slice(b"UTO");
    mrz[48..59].copy_from_slice(b"<<<<<<<<<<<");
    let mut composite = Vec::with_capacity(40);
    composite.extend_from_slice(&mrz[5..14]);
    composite.push(b'<');
    composite.extend_from_slice(remainder);
    composite.push(extended_check_digit);
    composite.push(b'<');
    composite.extend_from_slice(b"<<<<<<<");
    composite.extend_from_slice(&mrz[30..36]);
    composite.push(mrz[36]);
    composite.extend_from_slice(&mrz[38..44]);
    composite.push(mrz[44]);
    composite.extend_from_slice(&mrz[48..59]);
    mrz[59] = check_digit(&composite, false)?;
    mrz[60..90].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<");
    parse_mrz(&mrz)?;
    Ok(())
}
