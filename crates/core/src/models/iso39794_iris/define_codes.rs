// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{CommonBiometricErrorReason as C, ModernIrisErrorReason as R};
use crate::models::iso39794_common::wire::{self, Budget, Field, Fields, UnknownField};
use zeroize::Zeroizing;
/// Public schema vocabularies, distinct from their protected received values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisCodeDomain {
    EyeLabel,
    ImageKind,
    ImageFormat,
    Horizontal,
    Vertical,
    CompressionHistory,
    CaptureTechnology,
    RangingError,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisCodeSelection {
    Primitive,
    Direct,
    Fallback,
    OpaqueExtension,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisRangingError {
    Unassigned,
    Failed,
    Overflow,
}
impl IrisRangingError {
    pub fn code(self) -> u32 {
        match self {
            Self::Unassigned => 0,
            Self::Failed => 1,
            Self::Overflow => 2,
        }
    }
}
pub struct IrisCodeView<'a> {
    raw: &'a [u8],
    domain: IrisCodeDomain,
    code: Option<Zeroizing<u32>>,
    selection: IrisCodeSelection,
    extensions: Vec<UnknownField<'a>>,
}
impl IrisCodeDomain {
    pub fn is_choice(self) -> bool {
        matches!(
            self,
            Self::ImageKind | Self::ImageFormat | Self::CaptureTechnology
        )
    }
    pub(super) fn validate(self, n: u32) -> Result<(), R> {
        let valid = match self {
            Self::EyeLabel
            | Self::Horizontal
            | Self::Vertical
            | Self::CompressionHistory
            | Self::RangingError => n <= 2,
            Self::ImageKind => matches!(n, 1 | 2 | 3 | 7),
            Self::ImageFormat => n <= 4,
            Self::CaptureTechnology => n <= 1,
        };
        if valid { Ok(()) } else { Err(R::EnumCode) }
    }
}
impl<'a> IrisCodeView<'a> {
    pub(super) fn parse(
        domain: IrisCodeDomain,
        field: Field<'a>,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let (code, selection, extensions) = if !domain.is_choice() {
            (
                Some(Zeroizing::new(wire::number(field)?)),
                IrisCodeSelection::Primitive,
                Vec::new(),
            )
        } else {
            match field.context()? {
                0 => (
                    Some(Zeroizing::new(wire::number(field)?)),
                    IrisCodeSelection::Direct,
                    Vec::new(),
                ),
                1 => {
                    // ISO/IEC 39794-6 Annex A.1 defines image-format extensions
                    // without a fallback; other extensible codes retain one.
                    let opaque = domain == IrisCodeDomain::ImageFormat;
                    let fields =
                        Fields::parse(field, if opaque { &[] } else { &[false] }, true, budget)?;
                    let n = if opaque {
                        None
                    } else {
                        Some(Zeroizing::new(wire::number(fields.required(0)?)?))
                    };
                    (
                        n,
                        if opaque {
                            IrisCodeSelection::OpaqueExtension
                        } else {
                            IrisCodeSelection::Fallback
                        },
                        fields.unknown,
                    )
                }
                _ => return Err(C::Choice.into()),
            }
        };
        if let Some(n) = code.as_deref() {
            domain.validate(*n)?;
        }
        Ok(Self {
            raw: field.raw,
            domain,
            code,
            selection,
            extensions,
        })
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn domain(&self) -> IrisCodeDomain {
        self.domain
    }
    pub fn numeric_code(&self) -> Option<u32> {
        self.code.as_deref().copied()
    }
    pub fn selection(&self) -> IrisCodeSelection {
        self.selection
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
}
impl std::fmt::Debug for IrisCodeView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisCodeView([REDACTED])")
    }
}
impl zeroize::ZeroizeOnDrop for IrisCodeView<'_> {}
