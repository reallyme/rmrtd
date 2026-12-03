// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FingerBlockKind as K, FingerCodeDomain, FingerFieldName as N, FingerNode,
    MAX_MODERN_FINGER_BYTES, MAX_MODERN_FINGER_DEPTH, MAX_MODERN_FINGER_LIST,
    ModernFingerImageView,
    parse::{self, Work},
};
use crate::dg::{
    biometric::{BiometricKind, BiometricSubtype},
    encoding::LdsEncode,
};
use crate::errors::{CommonBiometricErrorReason as C, ModernFingerErrorReason as R};
use crate::memory::SensitiveBytes;
use crate::models::iso39794_common::{ChoiceEncoding, MAX_COMMON_ITEMS, wire};
use crate::parsing::ber_tlv::validate_der_with_child_limit;
use der_core::{Tag, TagNumber};
use zeroize::Zeroizing;
const CBEFF_SIDE_MASK: u8 = 3;
const CBEFF_DIGIT_MASK: u8 = 0x1c;

pub struct FingerBlockView<'a> {
    raw: &'a [u8],
    root: FingerNode<'a>,
}
impl<'a> FingerBlockView<'a> {
    pub fn parse(kind: K, raw: &'a [u8]) -> Result<Self, R> {
        if raw.len() > MAX_MODERN_FINGER_BYTES {
            return Err(R::TooLarge);
        }
        validate_der_with_child_limit(
            raw,
            MAX_MODERN_FINGER_DEPTH,
            super::MAX_MODERN_FINGER_WIRE_CHILDREN,
        )
        .map_err(|_| C::Der)?;
        let field = wire::exact(raw)?;
        if !matches!(kind, K::Enumeration(_)) && field.tag != root_tag(kind) {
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
    pub fn root(&self) -> &FingerNode<'a> {
        &self.root
    }
    pub fn images(&self) -> Result<Vec<ModernFingerImageView<'_, 'a>>, R> {
        let mut out = Vec::new();
        match self.root.kind() {
            K::Representation => {
                out.try_reserve_exact(1).map_err(|_| R::Allocation)?;
                out.push(ModernFingerImageView::from_node(&self.root)?);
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
                    out.push(ModernFingerImageView::from_node(node)?);
                }
            }
            _ => {}
        }
        Ok(out)
    }
    pub fn reported_subtype(&self) -> Result<BiometricSubtype, R> {
        let mut common = Zeroizing::new(None);
        for image in self.images()? {
            let code =
                super::codes::subtype_code(image.position().numeric_code().ok_or(R::Subtype)?);
            // ICAO 9303-10 table 49 assigns selectors, not independent digit
            // flags. Differing selectors cannot create a third claimed finger.
            *common = Some(common.map_or(code, |previous| {
                let side = if previous & CBEFF_SIDE_MASK == code & CBEFF_SIDE_MASK {
                    code & CBEFF_SIDE_MASK
                } else {
                    0
                };
                let digit = if previous & CBEFF_DIGIT_MASK == code & CBEFF_DIGIT_MASK {
                    code & CBEFF_DIGIT_MASK
                } else {
                    0
                };
                side | digit
            }));
        }
        BiometricSubtype::from_byte(BiometricKind::Finger, common.unwrap_or(0))
            .map_err(|_| R::Subtype)
    }
}
/// Protected received evidence. Encoding is an explicit independent erasing copy.
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_finger::FingerBlock;
/// fn duplicate(value:FingerBlock){let _=value.clone();}
/// ```
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_finger::FingerBlock;
/// fn escape(value:FingerBlock){let view=value.view();drop(value);drop(view);}
/// ```
pub struct FingerBlock {
    raw: SensitiveBytes,
    kind: K,
}
impl FingerBlock {
    pub fn parse(kind: K, raw: &[u8]) -> Result<Self, R> {
        FingerBlockView::parse(kind, raw)?;
        Ok(Self {
            raw: copy(raw)?,
            kind,
        })
    }
    pub fn new(kind: K, fields: &[&[u8]]) -> Result<Self, R> {
        if matches!(kind, K::Enumeration(_)) {
            return Err(C::Choice.into());
        }
        let raw = wire::encode_fields(
            root_tag(kind),
            fields,
            MAX_MODERN_FINGER_BYTES,
            MAX_MODERN_FINGER_LIST,
        )?;
        for field in fields {
            wire::exact(field)?;
        }
        FingerBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn new_enumeration(
        domain: FingerCodeDomain,
        code: u32,
        encoding: ChoiceEncoding,
        extensions: &[&[u8]],
    ) -> Result<Self, R> {
        if domain == FingerCodeDomain::ImageFormat && encoding == ChoiceEncoding::Extension {
            return Err(C::Choice.into());
        }
        let raw = wire::declared_choice(code, encoding == ChoiceEncoding::Extension, extensions)?;
        let kind = K::Enumeration(domain);
        FingerBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn new_format_extension(extensions: &[&[u8]]) -> Result<Self, R> {
        let raw = wire::encode_fields(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(1),
            },
            extensions,
            MAX_MODERN_FINGER_BYTES,
            MAX_COMMON_ITEMS,
        )?;
        let kind = K::Enumeration(FingerCodeDomain::ImageFormat);
        FingerBlockView::parse(kind, &raw)?;
        Ok(Self { raw, kind })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn kind(&self) -> K {
        self.kind
    }
    pub fn view(&self) -> Result<FingerBlockView<'_>, R> {
        FingerBlockView::parse(self.kind, &self.raw)
    }
}
fn root_tag(kind: K) -> Tag {
    if kind == K::Data {
        Tag::Application {
            constructed: true,
            number: TagNumber(4),
        }
    } else {
        Tag::Sequence
    }
}
fn copy(raw: &[u8]) -> Result<SensitiveBytes, R> {
    if raw.len() > MAX_MODERN_FINGER_BYTES {
        return Err(R::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(raw.len())
        .map_err(|_| R::Allocation)?;
    bytes.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
impl LdsEncode for FingerBlock {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(self.raw())
    }
}
impl LdsEncode for FingerBlockView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(self.raw)
    }
}
impl zeroize::ZeroizeOnDrop for FingerBlock {}
impl zeroize::ZeroizeOnDrop for FingerBlockView<'_> {}
impl std::fmt::Debug for FingerBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerBlock([REDACTED])")
    }
}
impl std::fmt::Debug for FingerBlockView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerBlockView([REDACTED])")
    }
}
