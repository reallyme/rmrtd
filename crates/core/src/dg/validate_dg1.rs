// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::encoding::LdsEncode;
use crate::dg::mrz_info::{self, ParsedMrz};
use crate::errors::{DataGroupValidationError, MrzErrorReason, ValidationContext};
use crate::memory::{MrzDate6, SensitiveBytes, SensitiveText};
use crate::parsing::ber_tlv::{parse_tlv_children, parse_tlv_exact};
use std::collections::BTreeMap;

pub const DG1_TAG: u32 = 0x61;
pub const DG1_MRZ_TAG: u32 = 0x5F1F;
pub use mrz_info::MrzDocumentType;
#[derive(Clone)]
pub struct Dg1Validation {
    mrz: ParsedMrz,
    received: SensitiveBytes,
}
impl Dg1Validation {
    pub fn mrz_length(&self) -> usize {
        self.mrz.raw().len()
    }
    pub fn document_type(&self) -> MrzDocumentType {
        self.mrz.document_type()
    }
    pub fn expose_secret_date_of_birth_fragment(&self) -> &MrzDate6 {
        self.mrz.expose_secret_date_of_birth_fragment()
    }
    pub fn expose_secret_expiry_date_fragment(&self) -> &MrzDate6 {
        self.mrz.expose_secret_expiry_date_fragment()
    }
    pub fn expose_secret_elements(&self) -> &BTreeMap<String, SensitiveText> {
        self.mrz.expose_secret_elements()
    }
    pub fn mrz(&self) -> &ParsedMrz {
        &self.mrz
    }
}
pub fn validate_dg1(bytes: &[u8]) -> Result<Dg1Validation, DataGroupValidationError> {
    let root = parse_tlv_exact(bytes)?;
    if root.tag != DG1_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: DG1_TAG,
            actual: root.tag,
        });
    }
    let children = parse_tlv_children(root.value)?;
    let child = children
        .first()
        .ok_or(DataGroupValidationError::MissingRequiredChildTag(
            DG1_MRZ_TAG,
        ))?;
    if child.tag != DG1_MRZ_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: DG1_MRZ_TAG,
            actual: child.tag,
        });
    }
    // LDS1 DG1 has one MRZ data element. Reject ambiguous duplicate or extra fields
    // instead of allowing an early successful match to hide trailing input.
    if children.len() != 1 {
        return Err(
            if children.iter().skip(1).any(|item| item.tag == DG1_MRZ_TAG) {
                MrzErrorReason::DuplicateField
            } else {
                MrzErrorReason::UnexpectedField
            }
            .into(),
        );
    }
    let mrz = mrz_info::parse_mrz(child.value)?;
    require_lds1_layout(mrz.document_type())?;
    Ok(Dg1Validation {
        mrz,
        received: SensitiveBytes::from_vec(bytes.to_vec()),
    })
}

pub(super) fn require_lds1_layout(layout: MrzDocumentType) -> Result<(), DataGroupValidationError> {
    // ICAO Doc 9303 Part 10 4.7.1 enumerates TD1, TD2 and TD3 for LDS1 DG1.
    // Part 7 visa layouts remain available to the standalone MRZ parser.
    match layout {
        MrzDocumentType::Td1 | MrzDocumentType::Td2 | MrzDocumentType::Td3 => Ok(()),
        _ => Err(DataGroupValidationError::InvalidContent(
            ValidationContext::Dg1MrzDocumentCode,
        )),
    }
}
impl LdsEncode for Dg1Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        Ok(self.received.clone())
    }
}
impl zeroize::ZeroizeOnDrop for Dg1Validation {}
impl std::fmt::Debug for Dg1Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg1Validation([REDACTED])")
    }
}
