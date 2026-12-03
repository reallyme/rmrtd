// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FaceBlockKind as K, FaceEnumDomain, FaceEnumEncoding, FaceNode, MAX_MODERN_FACE_BYTES,
    MAX_MODERN_FACE_DEPTH, MAX_MODERN_FACE_LIST, ModernFaceImageView,
    parse::{self, Work},
};
use crate::dg::encoding::LdsEncode;
use crate::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
use crate::memory::SensitiveBytes;
use crate::models::iso39794_common::{CommonProfile, MAX_COMMON_ITEMS, wire};
use crate::parsing::ber_tlv::validate_der_with_child_limit;
use der_core::{Tag, TagNumber};
use zeroize::Zeroizing;
/// Caller-selected schema/profile; primary ICAO metadata restrictions are
/// intentionally distinct from additional BIT instances (ICAO TR section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceProfile {
    Iso,
    EmrtdPrimary,
    EmrtdAdditional,
}
impl FaceProfile {
    pub(super) fn common(self) -> CommonProfile {
        if self == Self::Iso {
            CommonProfile::Iso
        } else {
            CommonProfile::Emrtd
        }
    }
}
pub struct FaceBlockView<'a> {
    raw: &'a [u8],
    root: FaceNode<'a>,
    profile: FaceProfile,
}
impl<'a> FaceBlockView<'a> {
    pub fn parse(kind: K, raw: &'a [u8], profile: FaceProfile) -> Result<Self, R> {
        if raw.len() > MAX_MODERN_FACE_BYTES {
            return Err(R::TooLarge);
        }
        validate_der_with_child_limit(
            raw,
            MAX_MODERN_FACE_DEPTH,
            super::MAX_MODERN_FACE_WIRE_CHILDREN,
        )
        .map_err(|_| C::Der)?;
        let field = wire::exact(raw)?;
        if !parse::is_choice(kind) && field.tag != root_tag(kind) {
            return Err(C::Tag.into());
        }
        let root = parse::parse(kind, field, profile, &mut Work::new())?;
        Ok(Self { raw, root, profile })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn root(&self) -> &FaceNode<'a> {
        &self.root
    }
    pub fn profile(&self) -> FaceProfile {
        self.profile
    }
    pub fn images(&self) -> Result<Vec<ModernFaceImageView<'_, 'a>>, R> {
        let mut out = Vec::new();
        super::image::collect(&self.root, &mut out)?;
        Ok(out)
    }
}
/// Complete protected received block. Borrowed metadata cannot outlive it.
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_face::FaceBlock;
/// fn duplicate(v:FaceBlock){let _=v.clone();}
/// ```
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_face::FaceBlock;
/// fn escape(v:FaceBlock){let view=v.view();drop(v);drop(view);}
/// ```
pub struct FaceBlock {
    raw: SensitiveBytes,
    kind: K,
    profile: FaceProfile,
}
impl FaceBlock {
    pub fn parse(kind: K, raw: &[u8], profile: FaceProfile) -> Result<Self, R> {
        FaceBlockView::parse(kind, raw, profile)?;
        Ok(Self {
            raw: copy(raw)?,
            kind,
            profile,
        })
    }
    /// Construct a SEQUENCE or application block from complete DER fields.
    /// Allocation is reserved before copying biometric evidence.
    pub fn new(kind: K, fields: &[&[u8]], profile: FaceProfile) -> Result<Self, R> {
        if parse::is_choice(kind) {
            return Err(C::Choice.into());
        }
        let raw = wire::encode_fields(
            root_tag(kind),
            fields,
            MAX_MODERN_FACE_BYTES,
            MAX_MODERN_FACE_LIST,
        )?;
        for field in fields {
            wire::exact(field)?;
        }
        FaceBlockView::parse(kind, &raw, profile)?;
        Ok(Self { raw, kind, profile })
    }
    pub fn new_enumeration(
        domain: FaceEnumDomain,
        code: u32,
        encoding: FaceEnumEncoding,
        extensions: &[&[u8]],
        profile: FaceProfile,
    ) -> Result<Self, R> {
        if domain == FaceEnumDomain::ImageFormat && encoding == FaceEnumEncoding::Fallback {
            return Err(C::Choice.into());
        }
        let raw = wire::declared_choice(code, encoding == FaceEnumEncoding::Fallback, extensions)?;
        let kind = K::Enumeration(domain);
        FaceBlockView::parse(kind, &raw, profile)?;
        Ok(Self { raw, kind, profile })
    }
    /// Assemble a known schema alternative from a validated selected block.
    pub fn new_choice(kind: K, selected: &FaceBlock, profile: FaceProfile) -> Result<Self, R> {
        use FaceEnumDomain as D;
        let number = match (kind, selected.kind) {
            (K::LandmarkCoordinates, K::Coordinates2D)
            | (K::ImageRepresentation, K::Image2D)
            | (K::LandmarkKind, K::Enumeration(D::Mpeg))
            | (K::AnthropometricLandmark, K::Enumeration(D::AnthropometricName)) => 0,
            (K::LandmarkCoordinates, K::Texture)
            | (K::LandmarkKind, K::AnthropometricLandmark)
            | (K::AnthropometricLandmark, K::Enumeration(D::AnthropometricPointName)) => 1,
            (K::LandmarkCoordinates, K::Coordinates3D)
            | (K::AnthropometricLandmark, K::Enumeration(D::AnthropometricPointId)) => 2,
            _ => return Err(C::Choice.into()),
        };
        let body = if parse::is_choice(selected.kind) {
            selected.raw()
        } else {
            wire::exact(selected.raw())?.body
        };
        let inner = wire::encode_fields(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(number),
            },
            &[body],
            MAX_MODERN_FACE_BYTES,
            1,
        )?;
        let raw = wire::encode_fields(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(0),
            },
            &[&inner],
            MAX_MODERN_FACE_BYTES,
            1,
        )?;
        FaceBlockView::parse(kind, &raw, profile)?;
        Ok(Self { raw, kind, profile })
    }
    pub fn new_extension_choice(
        kind: K,
        extensions: &[&[u8]],
        profile: FaceProfile,
    ) -> Result<Self, R> {
        if !parse::is_choice(kind)
            || matches!(kind,K::Enumeration(d)if d!=FaceEnumDomain::ImageFormat)
        {
            return Err(C::Choice.into());
        }
        let raw = wire::encode_fields(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(1),
            },
            extensions,
            MAX_MODERN_FACE_BYTES,
            MAX_COMMON_ITEMS,
        )?;
        FaceBlockView::parse(kind, &raw, profile)?;
        Ok(Self { raw, kind, profile })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn kind(&self) -> K {
        self.kind
    }
    pub fn profile(&self) -> FaceProfile {
        self.profile
    }
    pub fn view(&self) -> Result<FaceBlockView<'_>, R> {
        FaceBlockView::parse(self.kind, &self.raw, self.profile)
    }
}
fn root_tag(kind: K) -> Tag {
    if kind == K::Data {
        Tag::Application {
            constructed: true,
            number: TagNumber(5),
        }
    } else {
        Tag::Sequence
    }
}
pub(crate) fn copy(raw: &[u8]) -> Result<SensitiveBytes, R> {
    if raw.len() > MAX_MODERN_FACE_BYTES {
        return Err(R::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(raw.len())
        .map_err(|_| R::Allocation)?;
    bytes.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
impl zeroize::ZeroizeOnDrop for FaceBlock {}
impl LdsEncode for FaceBlock {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(&self.raw)
    }
}
impl LdsEncode for FaceBlockView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(self.raw)
    }
}
impl std::fmt::Debug for FaceBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceBlock([REDACTED])")
    }
}
impl std::fmt::Debug for FaceBlockView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceBlockView([REDACTED])")
    }
}

impl zeroize::ZeroizeOnDrop for FaceBlockView<'_> {}
