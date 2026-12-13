// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MrzDocumentType, numbers, positions::Positions};
use crate::errors::{DataGroupValidationError, ValidationContext};
use zeroize::Zeroizing;

pub(super) fn validate(
    layout: MrzDocumentType,
    raw: &[u8],
) -> Result<(), DataGroupValidationError> {
    let p = Positions::for_layout(layout).ok_or(DataGroupValidationError::InvalidContent(
        ValidationContext::Dg1MrzLength,
    ))?;
    let parts = numbers::read(layout, raw, &p)?;
    let (doc, birth, expiry, composite) = contexts(layout);
    if !numbers::verify_number(&parts) {
        return Err(DataGroupValidationError::InvalidContent(doc));
    }
    validate_check_digit(birth, &raw[p.birth.clone()], raw[p.birth_digit], false)?;
    validate_check_digit(expiry, &raw[p.expiry.clone()], raw[p.expiry_digit], false)?;
    // Part 4, 4.2.2.2 permits a filler check digit only for an unused field.
    if let Some(index) = p.personal_digit {
        validate_check_digit(
            ValidationContext::Dg1Td3PersonalNumberCheckDigit,
            &raw[p.optional1.clone()],
            raw[index],
            raw[p.optional1.clone()].iter().all(|byte| *byte == b'<'),
        )?;
    }
    if let Some(index) = p.composite {
        // Doc 9303 Parts 4–6, 4.2.4, covers exact wire positions. Padding and
        // continuation fields retain their original 7-3-1 weight alignment.
        let mut bytes = Zeroizing::new(Vec::with_capacity(50));
        match layout {
            MrzDocumentType::Td1 => {
                bytes.extend_from_slice(&raw[5..30]);
                bytes.extend_from_slice(&raw[30..37]);
                bytes.extend_from_slice(&raw[38..45]);
                bytes.extend_from_slice(&raw[48..59]);
            }
            MrzDocumentType::Td2 => {
                bytes.extend_from_slice(&raw[36..46]);
                bytes.extend_from_slice(&raw[49..56]);
                bytes.extend_from_slice(&raw[57..71]);
            }
            MrzDocumentType::Td3 => {
                bytes.extend_from_slice(&raw[44..54]);
                bytes.extend_from_slice(&raw[57..64]);
                bytes.extend_from_slice(&raw[65..87]);
            }
            _ => {}
        }
        validate_check_digit(composite, &bytes, raw[index], false)?;
    }
    Ok(())
}
fn contexts(
    layout: MrzDocumentType,
) -> (
    ValidationContext,
    ValidationContext,
    ValidationContext,
    ValidationContext,
) {
    use ValidationContext::{
        Dg1MrvaDateOfBirthCheckDigit, Dg1MrvaDocumentNumberCheckDigit, Dg1MrvaExpiryDateCheckDigit,
        Dg1MrvbDateOfBirthCheckDigit, Dg1MrvbDocumentNumberCheckDigit, Dg1MrvbExpiryDateCheckDigit,
        Dg1MrzLength, Dg1Td1CompositeCheckDigit, Dg1Td1DateOfBirthCheckDigit,
        Dg1Td1DocumentNumberCheckDigit, Dg1Td1ExpiryDateCheckDigit, Dg1Td2CompositeCheckDigit,
        Dg1Td2DateOfBirthCheckDigit, Dg1Td2DocumentNumberCheckDigit, Dg1Td2ExpiryDateCheckDigit,
        Dg1Td3CompositeCheckDigit, Dg1Td3DateOfBirthCheckDigit, Dg1Td3DocumentNumberCheckDigit,
        Dg1Td3ExpiryDateCheckDigit,
    };
    match layout {
        MrzDocumentType::Td1 => (
            Dg1Td1DocumentNumberCheckDigit,
            Dg1Td1DateOfBirthCheckDigit,
            Dg1Td1ExpiryDateCheckDigit,
            Dg1Td1CompositeCheckDigit,
        ),
        MrzDocumentType::Td2 => (
            Dg1Td2DocumentNumberCheckDigit,
            Dg1Td2DateOfBirthCheckDigit,
            Dg1Td2ExpiryDateCheckDigit,
            Dg1Td2CompositeCheckDigit,
        ),
        MrzDocumentType::Td3 => (
            Dg1Td3DocumentNumberCheckDigit,
            Dg1Td3DateOfBirthCheckDigit,
            Dg1Td3ExpiryDateCheckDigit,
            Dg1Td3CompositeCheckDigit,
        ),
        MrzDocumentType::Mrva => (
            Dg1MrvaDocumentNumberCheckDigit,
            Dg1MrvaDateOfBirthCheckDigit,
            Dg1MrvaExpiryDateCheckDigit,
            Dg1MrzLength,
        ),
        MrzDocumentType::Mrvb => (
            Dg1MrvbDocumentNumberCheckDigit,
            Dg1MrvbDateOfBirthCheckDigit,
            Dg1MrvbExpiryDateCheckDigit,
            Dg1MrzLength,
        ),
        MrzDocumentType::Unknown => (Dg1MrzLength, Dg1MrzLength, Dg1MrzLength, Dg1MrzLength),
    }
}
pub(super) fn validate_check_digit(
    field: ValidationContext,
    value: &[u8],
    digit: u8,
    prefer_filler: bool,
) -> Result<(), DataGroupValidationError> {
    let calculated = check_digit(value, prefer_filler)?;
    if digit == calculated || (prefer_filler && digit == b'0' && calculated == b'<') {
        Ok(())
    } else {
        Err(DataGroupValidationError::InvalidContent(field))
    }
}
/// ICAO Doc 9303 Part 3, 4.9: repeating 7-3-1 weights modulo ten.
pub fn check_digit(
    value: &[u8],
    prefer_filler_over_zero: bool,
) -> Result<u8, DataGroupValidationError> {
    let weights = [7_u32, 3, 1];
    let mut sum = 0_u32;
    for (index, byte) in value.iter().enumerate() {
        sum = (sum + weights[index % 3] * u32::from(decode_mrz_digit(*byte)?)) % 10;
    }
    if prefer_filler_over_zero && sum == 0 {
        Ok(b'<')
    } else {
        Ok(b'0'
            + u8::try_from(sum).map_err(|_| {
                DataGroupValidationError::ArithmeticOverflow(ValidationContext::Dg1MrzCharacter)
            })?)
    }
}
/// The check-digit utility accepts ASCII lowercase for explicit caller compatibility;
/// strict wire parsing validates its uppercase-only alphabet independently.
pub fn decode_mrz_digit(byte: u8) -> Result<u8, DataGroupValidationError> {
    match byte {
        b'<' => Ok(0),
        b'0'..=b'9' => Ok(byte - b'0'),
        b'A'..=b'Z' => Ok(byte - b'A' + 10),
        b'a'..=b'z' => Ok(byte - b'a' + 10),
        _ => Err(DataGroupValidationError::InvalidContent(
            ValidationContext::Dg1MrzCharacter,
        )),
    }
}
