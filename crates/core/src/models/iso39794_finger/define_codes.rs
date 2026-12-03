// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::biometric::{BiometricKind, BiometricSubtype};
use crate::errors::{CommonBiometricErrorReason as C, ModernFingerErrorReason as R};
use crate::models::iso39794_common::wire::{self, Budget, Field, Fields, UnknownField};
use zeroize::Zeroizing;

/// Public vocabulary identifiers; cached received codes use erasing storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerCodeDomain {
    Position,
    Impression,
    ImageFormat,
    Technology,
    AnnotationReason,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerCodeSelection {
    Direct,
    Fallback,
    OpaqueExtension,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerSamplingUnits {
    Inch,
    Centimetre,
}
impl TryFrom<u32> for FingerSamplingUnits {
    type Error = R;
    fn try_from(n: u32) -> Result<Self, R> {
        match n {
            0 => Ok(Self::Inch),
            1 => Ok(Self::Centimetre),
            _ => Err(R::EnumCode),
        }
    }
}
pub struct FingerCodeView<'a> {
    raw: &'a [u8],
    domain: FingerCodeDomain,
    code: Option<Zeroizing<u32>>,
    harmonized: Option<Zeroizing<u32>>,
    selection: FingerCodeSelection,
    extensions: Vec<UnknownField<'a>>,
}
impl<'a> FingerCodeView<'a> {
    pub(super) fn parse(
        domain: FingerCodeDomain,
        field: Field<'a>,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let mut harmonized = None;
        let (code, selection, extensions) = match field.context()? {
            0 => (
                Some(Zeroizing::new(wire::number(field)?)),
                FingerCodeSelection::Direct,
                Vec::new(),
            ),
            1 => {
                let no_fallback = domain == FingerCodeDomain::ImageFormat;
                let amended = matches!(
                    domain,
                    FingerCodeDomain::Position | FingerCodeDomain::Impression
                );
                // Annex A.1's image-format extension has no fallback. Amd.1's
                // ANSI/NIST additions are separate claims, never replacement ISO codes.
                let forms: &[bool] = if no_fallback {
                    &[]
                } else if amended {
                    &[false, false]
                } else {
                    &[false]
                };
                let fields = Fields::parse(field, forms, true, budget)?;
                let code = if no_fallback {
                    None
                } else {
                    Some(Zeroizing::new(wire::number(fields.required(0)?)?))
                };
                if amended && let Some(value) = fields.get(1) {
                    let code = Zeroizing::new(wire::number(value)?);
                    let valid = match domain {
                        FingerCodeDomain::Position => (23..=33).contains(&*code),
                        FingerCodeDomain::Impression => matches!(*code, 41 | 42),
                        _ => false,
                    };
                    if !valid {
                        return Err(R::EnumCode);
                    }
                    harmonized = Some(code);
                }
                (
                    code,
                    if no_fallback {
                        FingerCodeSelection::OpaqueExtension
                    } else {
                        FingerCodeSelection::Fallback
                    },
                    fields.unknown,
                )
            }
            _ => return Err(C::Choice.into()),
        };
        if let Some(code) = code.as_deref() {
            domain.validate(*code)?;
        }
        Ok(Self {
            raw: field.raw,
            domain,
            code,
            harmonized,
            selection,
            extensions,
        })
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn domain(&self) -> FingerCodeDomain {
        self.domain
    }
    pub fn numeric_code(&self) -> Option<u32> {
        self.code.as_deref().copied()
    }
    pub fn ansi_nist_code(&self) -> Option<u32> {
        self.harmonized.as_deref().copied()
    }
    pub fn selection(&self) -> FingerCodeSelection {
        self.selection
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
    pub fn is_individual_finger(&self) -> bool {
        self.domain == FingerCodeDomain::Position
            && self.harmonized.is_none()
            && self.numeric_code().is_some_and(|n| n <= 10)
    }
    /// Selectors reported by the ISO code or fallback, independently of the
    /// retained ANSI/NIST claim. Palm/foot codes never acquire a finger digit
    /// selector from a coincident number in another position vocabulary.
    pub fn cbeff_subtype(&self) -> Result<BiometricSubtype, R> {
        if self.domain != FingerCodeDomain::Position {
            return Err(R::Subtype);
        }
        BiometricSubtype::from_byte(
            BiometricKind::Finger,
            subtype_code(self.numeric_code().ok_or(R::Subtype)?),
        )
        .map_err(|_| R::Subtype)
    }
}
impl FingerCodeDomain {
    pub(super) fn validate(self, n: u32) -> Result<(), R> {
        let valid = match self {
            Self::Position => matches!(n,0..=10|13..=38|40..=55|60..=79|81..=86|999),
            Self::Impression => matches!(n, 0 | 1 | 4 | 8 | 24 | 25 | 28 | 29 | 41 | 42),
            Self::ImageFormat => n <= 4,
            Self::Technology => matches!(n,0..=7|9..=22),
            Self::AnnotationReason => n <= 6,
        };
        if valid { Ok(()) } else { Err(R::EnumCode) }
    }
}
pub(super) fn subtype_code(n: u32) -> u8 {
    match n {
        1 => 5,
        2 => 9,
        3 => 13,
        4 => 17,
        5 => 21,
        6 => 6,
        7 => 10,
        8 => 14,
        9 => 18,
        10 => 22,
        15 => 4,
        46 => 8,
        13
        | 16
        | 21..=28
        | 37
        | 40..=42
        | 47..=48
        | 51
        | 53
        | 61
        | 64..=68
        | 74..=75
        | 78
        | 81
        | 83
        | 85 => 1,
        14
        | 17
        | 29..=36
        | 38
        | 43..=45
        | 49..=50
        | 52
        | 54
        | 62
        | 69..=73
        | 76..=77
        | 79
        | 82
        | 84
        | 86 => 2,
        _ => 0,
    }
}
impl std::fmt::Debug for FingerCodeView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerCodeView([REDACTED])")
    }
}
impl zeroize::ZeroizeOnDrop for FingerCodeView<'_> {}
