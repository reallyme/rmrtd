// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    IrisBlockKind as K, IrisCodeDomain, IrisFieldName as N, IrisNode, MAX_MODERN_IRIS_BYTES,
    MAX_MODERN_IRIS_DEPTH, MAX_MODERN_IRIS_LIST, ModernIrisImageView,
    parse::{self, Work},
};
use crate::dg::encoding::LdsEncode;
use crate::errors::{CommonBiometricErrorReason as C, ModernIrisErrorReason as R};
use crate::memory::SensitiveBytes;
use crate::models::iso39794_common::{ChoiceEncoding, MAX_COMMON_ITEMS, wire};
use crate::parsing::ber_tlv::validate_der_with_child_limit;
use der_core::{Tag, TagNumber};
use zeroize::Zeroizing;
pub struct IrisBlockView<'a> {
    raw: &'a [u8],
    root: IrisNode<'a>,
}
impl<'a> IrisBlockView<'a> {
    pub fn parse(kind: K, raw: &'a [u8]) -> Result<Self, R> {
        if raw.len() > MAX_MODERN_IRIS_BYTES {
            return Err(R::TooLarge);
        }
        validate_der_with_child_limit(
            raw,
            MAX_MODERN_IRIS_DEPTH,
            super::MAX_MODERN_IRIS_WIRE_CHILDREN,
        )
        .map_err(|_| C::Der)?;
        let field = wire::exact(raw)?;
        let choice =
            matches!(kind, K::RangeOrError) || matches!(kind,K::Enumeration(d)if d.is_choice());
        if !choice && field.tag != root_tag(kind) {
            return Err(C::Tag.into());
        }
        Ok(Self {
            raw,
            root: parse::parse(kind, field, &mut Work::new())?,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn root(&self) -> &IrisNode<'a> {
        &self.root
    }
    pub fn images(&self) -> Result<Vec<ModernIrisImageView<'_, 'a>>, R> {
        let mut out = Vec::new();
        match self.root.kind() {
            K::Representation => {
                out.try_reserve_exact(1).map_err(|_| R::Allocation)?;
                out.push(ModernIrisImageView::from_node(&self.root)?);
            }
            K::Data | K::RepresentationList => {
                let name = if self.root.kind() == K::Data {
                    N::Representations
                } else {
                    N::Value
                };
                let representations = self.root.children(name).ok_or(C::MissingField)?;
                out.try_reserve_exact(representations.len())
                    .map_err(|_| R::Allocation)?;
                for node in representations {
                    out.push(ModernIrisImageView::from_node(node)?);
                }
            }
            _ => {}
        }
        Ok(out)
    }
    /// Common reported eye label; mixed or unspecified labels remain unspecified.
    pub fn reported_eye(&self) -> Result<crate::dg::biometric::Side, R> {
        let mut common = Zeroizing::new(None);
        for image in self.images()? {
            let code = match image.eye()? {
                crate::dg::biometric::Side::Unspecified => 0,
                crate::dg::biometric::Side::Right => 1,
                crate::dg::biometric::Side::Left => 2,
            };
            *common = Some(common.map_or(code, |previous| if previous == code { code } else { 0 }));
        }
        match common.unwrap_or(0) {
            0 => Ok(crate::dg::biometric::Side::Unspecified),
            1 => Ok(crate::dg::biometric::Side::Right),
            2 => Ok(crate::dg::biometric::Side::Left),
            _ => Err(R::Subtype),
        }
    }
}
/// Protected received evidence. Encoding is an explicit independent erasing copy.
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_iris::IrisBlock;
/// fn duplicate(value:IrisBlock){let _=value.clone();}
/// ```
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_iris::IrisBlock;
/// fn escape(value:IrisBlock){let view=value.view();drop(value);drop(view);}
/// ```
pub struct IrisBlock {
    raw: SensitiveBytes,
    kind: K,
}
impl IrisBlock {
    pub fn parse(kind: K, raw: &[u8]) -> Result<Self, R> {
        IrisBlockView::parse(kind, raw)?;
        Ok(Self {
            raw: copy(raw)?,
            kind,
        })
    }
    pub fn new(kind: K, fields: &[&[u8]]) -> Result<Self, R> {
        if matches!(kind, K::Enumeration(_) | K::RangeOrError) {
            return Err(C::Choice.into());
        }
        let raw = wire::encode_fields(
            root_tag(kind),
            fields,
            MAX_MODERN_IRIS_BYTES,
            MAX_MODERN_IRIS_LIST,
        )?;
        for field in fields {
            wire::exact(field)?;
        }
        IrisBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn new_enumeration(
        domain: IrisCodeDomain,
        code: u32,
        encoding: ChoiceEncoding,
        extensions: &[&[u8]],
    ) -> Result<Self, R> {
        if domain == IrisCodeDomain::ImageFormat && encoding == ChoiceEncoding::Extension {
            return Err(C::Choice.into());
        }
        if !domain.is_choice() && (encoding != ChoiceEncoding::Direct || !extensions.is_empty()) {
            return Err(C::Choice.into());
        }
        let encoded =
            wire::declared_choice(code, encoding == ChoiceEncoding::Extension, extensions)?;
        let raw = if domain.is_choice() {
            encoded
        } else {
            wire::encode_fields(
                Tag::Enumerated,
                &[wire::exact(&encoded)?.body],
                MAX_MODERN_IRIS_BYTES,
                1,
            )?
        };
        let kind = K::Enumeration(domain);
        IrisBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn new_format_extension(extensions: &[&[u8]]) -> Result<Self, R> {
        let raw = wire::encode_fields(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(1),
            },
            extensions,
            MAX_MODERN_IRIS_BYTES,
            MAX_COMMON_ITEMS,
        )?;
        let kind = K::Enumeration(IrisCodeDomain::ImageFormat);
        IrisBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn new_range_millimetres(distance: u16) -> Result<Self, R> {
        let raw = wire::declared_choice(u32::from(distance), false, &[])?;
        let kind = K::RangeOrError;
        IrisBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn new_range_error(error: super::IrisRangingError) -> Result<Self, R> {
        let value = wire::declared_choice(error.code(), false, &[])?;
        let raw = wire::encode_fields(
            Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(1),
            },
            &[wire::exact(&value)?.body],
            MAX_MODERN_IRIS_BYTES,
            1,
        )?;
        let kind = K::RangeOrError;
        IrisBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn kind(&self) -> K {
        self.kind
    }
    pub fn view(&self) -> Result<IrisBlockView<'_>, R> {
        IrisBlockView::parse(self.kind, &self.raw)
    }
}
fn root_tag(kind: K) -> Tag {
    if kind == K::Data {
        Tag::Application {
            constructed: true,
            number: TagNumber(6),
        }
    } else if matches!(kind,K::Enumeration(d)if !d.is_choice()) {
        Tag::Enumerated
    } else {
        Tag::Sequence
    }
}
fn copy(raw: &[u8]) -> Result<SensitiveBytes, R> {
    if raw.len() > MAX_MODERN_IRIS_BYTES {
        return Err(R::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(raw.len())
        .map_err(|_| R::Allocation)?;
    bytes.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
impl LdsEncode for IrisBlock {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(self.raw())
    }
}
impl LdsEncode for IrisBlockView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(self.raw)
    }
}
impl zeroize::ZeroizeOnDrop for IrisBlock {}
impl zeroize::ZeroizeOnDrop for IrisBlockView<'_> {}
impl std::fmt::Debug for IrisBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisBlock([REDACTED])")
    }
}
impl std::fmt::Debug for IrisBlockView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisBlockView([REDACTED])")
    }
}
