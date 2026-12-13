// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FingerBlockKind, FingerCodeView, FingerSamplingUnits};
use crate::models::iso39794_common::{CommonData, ScoreOrError, UnknownField};
use zeroize::Zeroizing;

/// Schema identifiers contain no received holder information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerFieldName {
    Version,
    Representations,
    Position,
    Impression,
    ImageFormat,
    ImageBytes,
    CaptureDate,
    CaptureDevice,
    Quality,
    Sampling,
    PositionComputed,
    Rotation,
    RotatedToVertical,
    LossilyCompressed,
    Segmentations,
    Annotations,
    Pad,
    Comments,
    VendorData,
    Model,
    Technology,
    Certifications,
    SamplesPerUnit,
    UnitDimension,
    Algorithm,
    Segments,
    Coordinates,
    Orientation,
    Confidence,
    AnnotationReason,
    X,
    Y,
    Value,
}

pub enum FingerValue<'a> {
    Unsigned(Zeroizing<u32>),
    Boolean(Zeroizing<bool>),
    Units(FingerSamplingUnits),
    Octets(&'a [u8]),
    Comments(Vec<&'a [u8]>),
    Child(Vec<FingerNode<'a>>),
    List(Vec<FingerNode<'a>>),
    Code(FingerCodeView<'a>),
    Common(CommonData<'a>),
    Confidence(ScoreOrError<'a>),
}
pub struct FingerField<'a> {
    pub(super) name: FingerFieldName,
    pub(super) raw: &'a [u8],
    pub(super) value: FingerValue<'a>,
}
impl<'a> FingerField<'a> {
    pub fn name(&self) -> FingerFieldName {
        self.name
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn value(&self) -> &FingerValue<'a> {
        &self.value
    }
}
/// Immutable modality fields borrow exact evidence; cached sensitive scalars
/// erase on drop. Their classifications do not establish identity or permission.
pub struct FingerNode<'a> {
    pub(super) kind: FingerBlockKind,
    pub(super) raw: &'a [u8],
    pub(super) fields: Vec<FingerField<'a>>,
    pub(super) extensions: Vec<UnknownField<'a>>,
}
impl<'a> FingerNode<'a> {
    pub fn kind(&self) -> FingerBlockKind {
        self.kind
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn fields(&self) -> &[FingerField<'a>] {
        &self.fields
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
    pub fn field(&self, name: FingerFieldName) -> Option<&FingerField<'a>> {
        self.fields.iter().find(|v| v.name == name)
    }
    pub fn unsigned(&self, name: FingerFieldName) -> Option<u32> {
        match self.field(name)?.value() {
            FingerValue::Unsigned(v) => Some(**v),
            _ => None,
        }
    }
    pub fn boolean(&self, name: FingerFieldName) -> Option<bool> {
        match self.field(name)?.value() {
            FingerValue::Boolean(v) => Some(**v),
            _ => None,
        }
    }
    pub fn code(&self, name: FingerFieldName) -> Option<&FingerCodeView<'a>> {
        match self.field(name)?.value() {
            FingerValue::Code(v) => Some(v),
            _ => None,
        }
    }
    pub fn children(&self, name: FingerFieldName) -> Option<&[FingerNode<'a>]> {
        match self.field(name)?.value() {
            FingerValue::Child(v) | FingerValue::List(v) => Some(v),
            _ => None,
        }
    }
    pub fn child(&self, name: FingerFieldName) -> Option<&FingerNode<'a>> {
        self.children(name)?.first()
    }
    pub fn octets(&self, name: FingerFieldName) -> Option<&'a [u8]> {
        match self.field(name)?.value() {
            FingerValue::Octets(v) => Some(v),
            _ => None,
        }
    }
}
impl std::fmt::Debug for FingerNode<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerNode([REDACTED])")
    }
}
impl std::fmt::Debug for FingerField<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerField([REDACTED])")
    }
}
impl std::fmt::Debug for FingerValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerValue([REDACTED])")
    }
}
impl zeroize::ZeroizeOnDrop for FingerNode<'_> {}
impl zeroize::ZeroizeOnDrop for FingerField<'_> {}
impl zeroize::ZeroizeOnDrop for FingerValue<'_> {}
