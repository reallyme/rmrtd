// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MrzDocumentType;
use std::ops::Range;
// Fixed byte directories: Doc 9303 Parts 4–7, section 4.2.2.
// These offsets are used only after exact layout length validation.
#[derive(Clone)]
pub(super) struct Positions {
    pub names: Range<usize>,
    pub number: Range<usize>,
    pub number_digit: usize,
    pub birth: Range<usize>,
    pub birth_digit: usize,
    pub sex: usize,
    pub expiry: Range<usize>,
    pub expiry_digit: usize,
    pub nationality: Range<usize>,
    pub optional1: Range<usize>,
    pub optional2: Range<usize>,
    pub composite: Option<usize>,
    pub personal_digit: Option<usize>,
}
impl Positions {
    pub fn for_layout(layout: MrzDocumentType) -> Option<Self> {
        match layout {
            MrzDocumentType::Td1 => Some(Self {
                names: 60..90,
                number: 5..14,
                number_digit: 14,
                birth: 30..36,
                birth_digit: 36,
                sex: 37,
                expiry: 38..44,
                expiry_digit: 44,
                nationality: 45..48,
                optional1: 15..30,
                optional2: 48..59,
                composite: Some(59),
                personal_digit: None,
            }),
            MrzDocumentType::Td2 | MrzDocumentType::Mrvb => Some(Self {
                names: 5..36,
                number: 36..45,
                number_digit: 45,
                birth: 49..55,
                birth_digit: 55,
                sex: 56,
                expiry: 57..63,
                expiry_digit: 63,
                nationality: 46..49,
                optional1: if layout == MrzDocumentType::Td2 {
                    64..71
                } else {
                    64..72
                },
                optional2: 0..0,
                composite: if layout == MrzDocumentType::Td2 {
                    Some(71)
                } else {
                    None
                },
                personal_digit: None,
            }),
            MrzDocumentType::Td3 | MrzDocumentType::Mrva => Some(Self {
                names: 5..44,
                number: 44..53,
                number_digit: 53,
                birth: 57..63,
                birth_digit: 63,
                sex: 64,
                expiry: 65..71,
                expiry_digit: 71,
                nationality: 54..57,
                optional1: if layout == MrzDocumentType::Td3 {
                    72..86
                } else {
                    72..88
                },
                optional2: 0..0,
                composite: if layout == MrzDocumentType::Td3 {
                    Some(87)
                } else {
                    None
                },
                personal_digit: if layout == MrzDocumentType::Td3 {
                    Some(86)
                } else {
                    None
                },
            }),
            MrzDocumentType::Unknown => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzField {
    DocumentCode,
    Issuer,
    Name,
    DocumentNumber,
    Birth,
    Expiry,
    Sex,
    Nationality,
    Optional1,
    Optional2,
}
impl Positions {
    pub fn range(&self, field: MrzField) -> Range<usize> {
        match field {
            MrzField::DocumentCode => 0..2,
            MrzField::Issuer => 2..5,
            MrzField::Name => self.names.clone(),
            MrzField::DocumentNumber => self.number.clone(),
            MrzField::Birth => self.birth.clone(),
            MrzField::Expiry => self.expiry.clone(),
            MrzField::Sex => self.sex..self.sex.checked_add(1).unwrap_or(self.sex),
            MrzField::Nationality => self.nationality.clone(),
            MrzField::Optional1 => self.optional1.clone(),
            MrzField::Optional2 => self.optional2.clone(),
        }
    }
}
