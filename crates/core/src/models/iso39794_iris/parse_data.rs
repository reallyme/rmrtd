// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{IrisBlockKind, IrisCodeView, IrisRangingError};
use crate::models::iso39794_common::{CommonData, UnknownField};
use zeroize::Zeroizing;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisFieldName {
    Version,
    Representations,
    EyeLabel,
    ImageKind,
    BitDepth,
    ImageFormat,
    Horizontal,
    Vertical,
    CompressionHistory,
    CaptureDate,
    ImageBytes,
    Range,
    CaptureDevice,
    Quality,
    RollAngle,
    Localisation,
    Pad,
    Model,
    Technology,
    Certifications,
    Angle,
    Uncertainty,
    XSmallest,
    XLargest,
    YSmallest,
    YLargest,
    DiameterSmallest,
    DiameterLargest,
    Value,
}
/// Distance and reported estimation failures are distinct received claims.
pub enum IrisRangeValue<'a> {
    Millimetres(Zeroizing<u16>),
    Error(IrisCodeView<'a>),
}
impl IrisRangeValue<'_> {
    pub fn distance_mm(&self) -> Option<u16> {
        match self {
            Self::Millimetres(v) => Some(**v),
            _ => None,
        }
    }
    pub fn reported_error(&self) -> Option<IrisRangingError> {
        let Self::Error(value) = self else {
            return None;
        };
        match value.numeric_code()? {
            0 => Some(IrisRangingError::Unassigned),
            1 => Some(IrisRangingError::Failed),
            2 => Some(IrisRangingError::Overflow),
            _ => None,
        }
    }
}
pub enum IrisValue<'a> {
    Unsigned(Zeroizing<u32>),
    Code(IrisCodeView<'a>),
    Range(IrisRangeValue<'a>),
    Octets(&'a [u8]),
    Child(Vec<IrisNode<'a>>),
    List(Vec<IrisNode<'a>>),
    Common(CommonData<'a>),
}
pub struct IrisField<'a> {
    pub(super) name: IrisFieldName,
    pub(super) raw: &'a [u8],
    pub(super) value: IrisValue<'a>,
}
impl<'a> IrisField<'a> {
    pub fn name(&self) -> IrisFieldName {
        self.name
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn value(&self) -> &IrisValue<'a> {
        &self.value
    }
}
/// Immutable typed metadata borrows its evidence; cached sensitive scalars erase.
pub struct IrisNode<'a> {
    pub(super) kind: IrisBlockKind,
    pub(super) raw: &'a [u8],
    pub(super) fields: Vec<IrisField<'a>>,
    pub(super) extensions: Vec<UnknownField<'a>>,
}
impl<'a> IrisNode<'a> {
    pub fn kind(&self) -> IrisBlockKind {
        self.kind
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn fields(&self) -> &[IrisField<'a>] {
        &self.fields
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
    pub fn field(&self, name: IrisFieldName) -> Option<&IrisField<'a>> {
        self.fields.iter().find(|v| v.name == name)
    }
    pub fn unsigned(&self, name: IrisFieldName) -> Option<u32> {
        match self.field(name)?.value() {
            IrisValue::Unsigned(v) => Some(**v),
            _ => None,
        }
    }
    pub fn code(&self, name: IrisFieldName) -> Option<&IrisCodeView<'a>> {
        match self.field(name)?.value() {
            IrisValue::Code(v) => Some(v),
            _ => None,
        }
    }
    pub fn range(&self, name: IrisFieldName) -> Option<&IrisRangeValue<'a>> {
        match self.field(name)?.value() {
            IrisValue::Range(v) => Some(v),
            _ => None,
        }
    }
    pub fn children(&self, name: IrisFieldName) -> Option<&[IrisNode<'a>]> {
        match self.field(name)?.value() {
            IrisValue::Child(v) | IrisValue::List(v) => Some(v),
            _ => None,
        }
    }
    pub fn child(&self, name: IrisFieldName) -> Option<&IrisNode<'a>> {
        self.children(name)?.first()
    }
    pub fn octets(&self, name: IrisFieldName) -> Option<&'a [u8]> {
        match self.field(name)?.value() {
            IrisValue::Octets(v) => Some(v),
            _ => None,
        }
    }
}
impl std::fmt::Debug for IrisNode<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisNode([REDACTED])")
    }
}
impl std::fmt::Debug for IrisField<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisField([REDACTED])")
    }
}
impl std::fmt::Debug for IrisValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisValue([REDACTED])")
    }
}
impl std::fmt::Debug for IrisRangeValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisRangeValue([REDACTED])")
    }
}
impl zeroize::ZeroizeOnDrop for IrisNode<'_> {}
impl zeroize::ZeroizeOnDrop for IrisField<'_> {}
impl zeroize::ZeroizeOnDrop for IrisValue<'_> {}
impl zeroize::ZeroizeOnDrop for IrisRangeValue<'_> {}
