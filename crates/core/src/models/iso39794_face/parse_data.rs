// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FaceBlockKind, FaceEnumerationView, FaceFieldName, MAX_MODERN_FACE_INTEGER_BYTES};
use crate::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
use crate::models::iso39794_common::{
    CommonData,
    wire::{Field, UnknownField},
};
use der_core::{AnyRef, Tag};
use zeroize::Zeroizing;
/// Canonical nonnegative integer evidence, without truncation to a machine word.
pub struct FaceIntegerView<'a> {
    bytes: &'a [u8],
}
impl<'a> FaceIntegerView<'a> {
    pub(super) fn parse(field: Field<'a>) -> Result<Self, R> {
        field.form(false)?;
        if field.body.len() > MAX_MODERN_FACE_INTEGER_BYTES {
            return Err(R::IntegerLimit);
        }
        let n = AnyRef::new(Tag::Integer, field.body)
            .and_then(|v| v.decode_as::<der_core::asn1::UintRef<'a>>())
            .map_err(|_| C::Integer)?;
        Ok(Self {
            bytes: n.as_bytes(),
        })
    }
    pub fn magnitude(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn to_u64(&self) -> Result<u64, R> {
        self.bytes.iter().try_fold(0u64, |n, b| {
            n.checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(*b)))
                .ok_or(R::Range)
        })
    }
}
// Alternatives describe syntax only, never identity or authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceAlternative {
    Direct,
    Extension,
    Mpeg,
    Anthropometric,
    Name,
    PointName,
    PointId,
    Cartesian2D,
    Texture,
    Cartesian3D,
    Image2D,
}
pub enum FaceValue<'a> {
    Unsigned(FaceIntegerView<'a>),
    /// AngleValue is measured in degrees, as declared in the ISO common face schema.
    Angle(Zeroizing<i16>),
    Boolean(Zeroizing<bool>),
    Octets(&'a [u8]),
    Child(Vec<FaceNode<'a>>),
    List(Vec<FaceNode<'a>>),
    Enumeration(FaceEnumerationView<'a>),
    Common(CommonData<'a>),
}
pub struct FaceField<'a> {
    pub(super) name: FaceFieldName,
    pub(super) raw: &'a [u8],
    pub(super) value: FaceValue<'a>,
}
impl<'a> FaceField<'a> {
    pub fn name(&self) -> FaceFieldName {
        self.name
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn value(&self) -> &FaceValue<'a> {
        &self.value
    }
}
/// Validated immutable domain fields. Raw slices borrow the evidence owner;
/// the only cached sensitive scalars are held in erasing wrappers.
pub struct FaceNode<'a> {
    pub(super) kind: FaceBlockKind,
    pub(super) raw: &'a [u8],
    pub(super) fields: Vec<FaceField<'a>>,
    pub(super) extensions: Vec<UnknownField<'a>>,
    pub(super) alternative: Option<FaceAlternative>,
}
impl<'a> FaceNode<'a> {
    pub fn kind(&self) -> FaceBlockKind {
        self.kind
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn fields(&self) -> &[FaceField<'a>] {
        &self.fields
    }
    pub fn field(&self, name: FaceFieldName) -> Option<&FaceField<'a>> {
        self.fields.iter().find(|f| f.name == name)
    }
    pub fn alternative(&self) -> Option<FaceAlternative> {
        self.alternative
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
    pub fn unsigned(&self, name: FaceFieldName) -> Option<&FaceIntegerView<'a>> {
        match self.field(name)?.value() {
            FaceValue::Unsigned(v) => Some(v),
            _ => None,
        }
    }
    pub fn boolean(&self, name: FaceFieldName) -> Option<bool> {
        match self.field(name)?.value() {
            FaceValue::Boolean(v) => Some(**v),
            _ => None,
        }
    }
    pub fn octets(&self, name: FaceFieldName) -> Option<&'a [u8]> {
        match self.field(name)?.value() {
            FaceValue::Octets(v) => Some(v),
            _ => None,
        }
    }
    pub fn enumeration(&self, name: FaceFieldName) -> Option<&FaceEnumerationView<'a>> {
        match self.field(name)?.value() {
            FaceValue::Enumeration(v) => Some(v),
            _ => None,
        }
    }
    pub fn children(&self, name: FaceFieldName) -> Option<&[FaceNode<'a>]> {
        match self.field(name)?.value() {
            FaceValue::Child(v) | FaceValue::List(v) => Some(v),
            _ => None,
        }
    }
    pub fn child(&self, name: FaceFieldName) -> Option<&FaceNode<'a>> {
        self.children(name)?.first()
    }
}
impl std::fmt::Debug for FaceNode<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceNode([REDACTED])")
    }
}
impl std::fmt::Debug for FaceValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceValue([REDACTED])")
    }
}
impl std::fmt::Debug for FaceField<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceField([REDACTED])")
    }
}
impl std::fmt::Debug for FaceIntegerView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceIntegerView([REDACTED])")
    }
}

impl zeroize::ZeroizeOnDrop for FaceNode<'_> {}
impl zeroize::ZeroizeOnDrop for FaceValue<'_> {}
impl zeroize::ZeroizeOnDrop for FaceField<'_> {}
