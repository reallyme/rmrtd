// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "mrz_info/check_digits.rs"]
mod check_digits;
#[path = "mrz_info/parse_dates.rs"]
mod dates;
#[path = "mrz_info/encode.rs"]
mod encoding;
#[path = "mrz_info/parse_layouts.rs"]
mod layouts;
#[path = "mrz_info/parse_numbers.rs"]
mod numbers;
#[path = "mrz_info/define_positions.rs"]
mod positions;
#[path = "mrz_info/derive_projection.rs"]
mod projection;
pub use check_digits::{check_digit, decode_mrz_digit};
pub use dates::{
    CalendarDate, DateResolution, DateWindow, ExpiryStatus, MrzDate, MrzDateAssessment,
    MrzDatePolicy, MrzDateRole,
};
pub use encoding::parse_mrz_text;
pub use positions::MrzField;
pub use projection::{MrzIdentity, MrzSex, NameCompleteness};
#[cfg(test)]
#[path = "mrz_info/tests/test_mrz_info.rs"]
mod tests;
use crate::dg::country_codes::MrzCountryCode;
use crate::errors::DataGroupValidationError;
use crate::memory::{MAX_MRZ_LEN, MrzDate6, SensitiveText};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzDocumentType {
    Td1,
    Td2,
    Td3,
    Mrva,
    Mrvb,
    Unknown,
}

#[derive(Clone)]
pub struct ParsedMrz {
    document_type: MrzDocumentType,
    raw: crate::memory::SensitiveBytes,
    identity: MrzIdentity,
    issuer: MrzCountryCode,
    nationality: MrzCountryCode,
    birth: MrzDate,
    expiry: MrzDate,
    date_of_birth_fragment: MrzDate6,
    expiry_date_fragment: MrzDate6,
    elements: BTreeMap<String, SensitiveText>,
}

impl ParsedMrz {
    #[must_use]
    pub fn document_type(&self) -> MrzDocumentType {
        self.document_type
    }

    #[must_use]
    pub fn expose_secret_date_of_birth_fragment(&self) -> &MrzDate6 {
        &self.date_of_birth_fragment
    }

    #[must_use]
    pub fn expose_secret_expiry_date_fragment(&self) -> &MrzDate6 {
        &self.expiry_date_fragment
    }

    #[must_use]
    pub fn expose_secret_elements(&self) -> &BTreeMap<String, SensitiveText> {
        &self.elements
    }
}

pub fn parse_mrz(mrz: &[u8]) -> Result<ParsedMrz, DataGroupValidationError> {
    if mrz.is_empty() {
        return Err(DataGroupValidationError::LengthBelowMinimum {
            field: crate::errors::ValidationContext::Dg1Mrz,
            minimum: 1,
            actual: 0,
        });
    }
    if mrz.len() > MAX_MRZ_LEN {
        return Err(DataGroupValidationError::LengthAboveMaximum {
            field: crate::errors::ValidationContext::Dg1Mrz,
            maximum: MAX_MRZ_LEN,
            actual: mrz.len(),
        });
    }
    validate_mrz_charset(mrz)?;

    let document_type = get_mrz_type(mrz)?;
    if document_type == MrzDocumentType::Unknown {
        return Err(DataGroupValidationError::InvalidContent(
            crate::errors::ValidationContext::Dg1MrzLength,
        ));
    }
    check_digits::validate(document_type, mrz)?;
    validate_document_code_consistency(document_type, mrz)?;
    let (issuer, nationality) = validate_issuing_and_nationality_codes(document_type, mrz)?;
    let positions = positions::Positions::for_layout(document_type).ok_or(
        DataGroupValidationError::InvalidContent(crate::errors::ValidationContext::Dg1MrzLength),
    )?;
    let date_of_birth_fragment = layouts::fragment(&mrz[positions.birth.clone()])?;
    let expiry_date_fragment = layouts::fragment(&mrz[positions.expiry.clone()])?;
    let birth = MrzDate::parse(&mrz[positions.birth.clone()], MrzDateRole::Birth)?;
    let expiry = MrzDate::parse(&mrz[positions.expiry.clone()], MrzDateRole::Expiry)?;
    let identity = MrzIdentity::from_wire(document_type, mrz, &positions)?;
    let elements = layouts::raw_elements(mrz, &positions);
    Ok(ParsedMrz {
        document_type,
        raw: crate::memory::SensitiveBytes::from_vec(mrz.to_vec()),
        identity,
        issuer,
        nationality,
        birth,
        expiry,
        date_of_birth_fragment,
        expiry_date_fragment,
        elements,
    })
}

fn validate_issuing_and_nationality_codes(
    document_type: MrzDocumentType,
    mrz: &[u8],
) -> Result<(MrzCountryCode, MrzCountryCode), DataGroupValidationError> {
    let (issuing, issuing_field, nationality, nationality_field) = match document_type {
        MrzDocumentType::Td1 => (
            &mrz[2..5],
            crate::errors::ValidationContext::Dg1Td1IssuingStateOrOrganization,
            &mrz[45..48],
            crate::errors::ValidationContext::Dg1Td1Nationality,
        ),
        MrzDocumentType::Td2 => (
            &mrz[2..5],
            crate::errors::ValidationContext::Dg1Td2IssuingStateOrOrganization,
            &mrz[46..49],
            crate::errors::ValidationContext::Dg1Td2Nationality,
        ),
        MrzDocumentType::Td3 => (
            &mrz[2..5],
            crate::errors::ValidationContext::Dg1Td3IssuingStateOrOrganization,
            &mrz[54..57],
            crate::errors::ValidationContext::Dg1Td3Nationality,
        ),
        MrzDocumentType::Mrva => (
            &mrz[2..5],
            crate::errors::ValidationContext::Dg1MrvaIssuingStateOrOrganization,
            &mrz[54..57],
            crate::errors::ValidationContext::Dg1MrvaNationality,
        ),
        MrzDocumentType::Mrvb => (
            &mrz[2..5],
            crate::errors::ValidationContext::Dg1MrvbIssuingStateOrOrganization,
            &mrz[46..49],
            crate::errors::ValidationContext::Dg1MrvbNationality,
        ),
        MrzDocumentType::Unknown => {
            return Err(DataGroupValidationError::InvalidContent(
                crate::errors::ValidationContext::Dg1MrzLength,
            ));
        }
    };

    Ok((
        validate_country_code(issuing_field, issuing)?,
        validate_country_code(nationality_field, nationality)?,
    ))
}

fn validate_country_code(
    field: crate::errors::ValidationContext,
    code: &[u8],
) -> Result<MrzCountryCode, DataGroupValidationError> {
    let value =
        std::str::from_utf8(code).map_err(|_| DataGroupValidationError::InvalidContent(field))?;
    MrzCountryCode::parse(value).map_err(|_| DataGroupValidationError::InvalidContent(field))
}

fn validate_document_code_consistency(
    document_type: MrzDocumentType,
    mrz: &[u8],
) -> Result<(), DataGroupValidationError> {
    if mrz.len() < 2 {
        return Err(DataGroupValidationError::LengthBelowMinimum {
            field: crate::errors::ValidationContext::Dg1Mrz,
            minimum: 2,
            actual: mrz.len(),
        });
    }
    let code = mrz[0];
    let consistent = match document_type {
        MrzDocumentType::Td1 | MrzDocumentType::Td2 => matches!(code, b'C' | b'I' | b'A'),
        MrzDocumentType::Td3 => matches!(code, b'P'),
        MrzDocumentType::Mrva | MrzDocumentType::Mrvb => matches!(code, b'V'),
        MrzDocumentType::Unknown => false,
    };
    // Parts 5/6, 4.2.2 note k reserves particular secondary codes. TD1 AC
    // remains available for crew certificates. TD3 readers also accept valid
    // older documents without the secondary codes now specified by Part 4, 4.4.
    let second = mrz[1];
    let consistent = consistent
        && (second.is_ascii_uppercase() || second == b'<')
        && match document_type {
            MrzDocumentType::Td1 => second != b'V' && !(code == b'A' && second == b'I'),
            MrzDocumentType::Td2 => second != b'V' && !(code == b'A' && second == b'C'),
            _ => true,
        };
    if consistent {
        Ok(())
    } else {
        Err(DataGroupValidationError::InvalidContent(
            crate::errors::ValidationContext::Dg1MrzDocumentCode,
        ))
    }
}

// Doc 9303 Part 3, 4.3 defines the uppercase MRZ wire alphabet.
fn validate_mrz_charset(mrz: &[u8]) -> Result<(), DataGroupValidationError> {
    for &byte in mrz {
        if !byte.is_ascii_uppercase() && !byte.is_ascii_digit() && byte != b'<' {
            return Err(DataGroupValidationError::InvalidContent(
                crate::errors::ValidationContext::Dg1MrzCharacter,
            ));
        }
    }
    Ok(())
}

fn get_mrz_type(mrz: &[u8]) -> Result<MrzDocumentType, DataGroupValidationError> {
    if mrz.is_empty() {
        return Err(DataGroupValidationError::LengthBelowMinimum {
            field: crate::errors::ValidationContext::Dg1Mrz,
            minimum: 1,
            actual: 0,
        });
    }

    let document_code = mrz[0].to_ascii_uppercase();
    Ok(match mrz.len() {
        0x5A => MrzDocumentType::Td1,
        0x48 => {
            if document_code == b'V' {
                MrzDocumentType::Mrvb
            } else {
                MrzDocumentType::Td2
            }
        }
        0x58 => {
            if document_code == b'V' {
                MrzDocumentType::Mrva
            } else {
                MrzDocumentType::Td3
            }
        }
        _ => MrzDocumentType::Unknown,
    })
}

// Moving protected projections preserves their individual destruction guarantees.
impl zeroize::ZeroizeOnDrop for ParsedMrz {}

fn trim_trailing_fillers(value: &[u8]) -> &[u8] {
    match value.iter().rposition(|byte| *byte != b'<') {
        Some(last) => &value[..=last],
        None => &value[..0],
    }
}
impl ParsedMrz {
    pub fn issuer(&self) -> &MrzCountryCode {
        &self.issuer
    }
    pub fn nationality(&self) -> &MrzCountryCode {
        &self.nationality
    }
    pub fn raw(&self) -> &[u8] {
        self.raw.as_slice()
    }
    pub fn identity(&self) -> &MrzIdentity {
        &self.identity
    }
    pub fn date_of_birth(&self) -> &MrzDate {
        &self.birth
    }
    pub fn date_of_expiry(&self) -> &MrzDate {
        &self.expiry
    }
    pub fn raw_field(&self, field: MrzField) -> Option<&[u8]> {
        positions::Positions::for_layout(self.document_type)
            .and_then(|p| self.raw.get(p.range(field)))
    }
}
impl std::fmt::Debug for ParsedMrz {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ParsedMrz([REDACTED])")
    }
}
