// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::FaceProfile;
use crate::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
use crate::models::iso39794_common::wire::{self, Budget, Field, Fields, UnknownField};
use zeroize::Zeroizing;
// Vocabulary identifiers are public schema classifications, not holder attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceEnumDomain {
    Gender,
    EyeColour,
    HairColour,
    CaptureTechnology,
    ImageFormat,
    ImageKind,
    LossyAttempts,
    ColourSpace,
    Mpeg,
    AnthropometricName,
    AnthropometricPointName,
    AnthropometricPointId,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceEnumEncoding {
    Direct,
    Fallback,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceEnumSelection {
    Direct,
    Fallback,
    OpaqueExtension,
}
pub struct FaceEnumerationView<'a> {
    raw: &'a [u8],
    domain: FaceEnumDomain,
    code: Option<Zeroizing<u32>>,
    selection: FaceEnumSelection,
    extensions: Vec<UnknownField<'a>>,
}
impl<'a> FaceEnumerationView<'a> {
    pub(super) fn parse(
        domain: FaceEnumDomain,
        field: Field<'a>,
        profile: FaceProfile,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let alternative = field.context()?;
        // ICAO TR 4.1 changes enumerations WITH a fallback. Annex A.2 leaves
        // ImageDataFormat as direct code [0] or an extension WITHOUT a fallback.
        if profile != FaceProfile::Iso && domain != FaceEnumDomain::ImageFormat && alternative != 1
        {
            return Err(R::Profile);
        }
        let (code, selection, extensions) = match alternative {
            0 => (
                Some(Zeroizing::new(wire::number(field)?)),
                FaceEnumSelection::Direct,
                Vec::new(),
            ),
            1 => {
                let no_fallback = domain == FaceEnumDomain::ImageFormat;
                let fields = Fields::parse(
                    field,
                    if no_fallback { &[] } else { &[false] },
                    true,
                    budget,
                )?;
                let n = if no_fallback {
                    None
                } else {
                    Some(Zeroizing::new(wire::number(fields.required(0)?)?))
                };
                (
                    n,
                    if no_fallback {
                        FaceEnumSelection::OpaqueExtension
                    } else {
                        FaceEnumSelection::Fallback
                    },
                    fields.unknown,
                )
            }
            _ => return Err(C::Choice.into()),
        };
        if let Some(n) = code.as_deref() {
            domain.validate(*n, profile)?;
        } else if profile == FaceProfile::EmrtdPrimary {
            return Err(R::Profile);
        }
        Ok(Self {
            raw: field.raw,
            domain,
            code,
            selection,
            extensions,
        })
    }
    pub fn domain(&self) -> FaceEnumDomain {
        self.domain
    }
    pub fn numeric_code(&self) -> Option<u32> {
        self.code.as_deref().copied()
    }
    pub fn selection(&self) -> FaceEnumSelection {
        self.selection
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
}
impl FaceEnumDomain {
    fn validate(self, n: u32, profile: FaceProfile) -> Result<(), R> {
        let maximum = match self {
            Self::Gender => 3,
            Self::EyeColour | Self::HairColour => 9,
            Self::CaptureTechnology | Self::ColourSpace => 6,
            Self::ImageFormat => 7,
            Self::ImageKind => 1,
            Self::LossyAttempts => 3,
            Self::Mpeg => 87,
            Self::AnthropometricName => 60,
            Self::AnthropometricPointName => 36,
            Self::AnthropometricPointId => 62,
        };
        if n > maximum {
            return Err(R::EnumCode);
        }
        // ICAO TR 5.1/5.3/5.4 apply to the primary facial instance. Additional
        // instances retain the general code vocabularies, with ICAO framing.
        if profile == FaceProfile::EmrtdPrimary
            && ((self == Self::Gender && n == 0)
                || (self == Self::ImageFormat && !(2..=4).contains(&n))
                || (self == Self::ImageKind && n != 0))
        {
            return Err(R::Profile);
        }
        Ok(())
    }
}
impl zeroize::ZeroizeOnDrop for FaceEnumerationView<'_> {}
impl std::fmt::Debug for FaceEnumerationView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceEnumerationView([REDACTED])")
    }
}
