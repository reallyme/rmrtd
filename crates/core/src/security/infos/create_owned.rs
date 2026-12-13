// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    MAX_SECURITY_INFOS_BYTES, SecurityInfoErrorReason as Reason, SecurityInfoView,
    SecurityInfosView,
};
use crate::dg::encoding::LdsEncode;
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;
pub(super) fn copy(raw: &[u8]) -> Result<SensitiveBytes, Reason> {
    let mut out = allocate(raw.len())?;
    out.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
pub(super) fn allocate(length: usize) -> Result<Zeroizing<Vec<u8>>, Reason> {
    if length > MAX_SECURITY_INFOS_BYTES {
        return Err(Reason::Size);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(length)
        .map_err(|_| Reason::Allocation)?;
    Ok(out)
}
// Cloning creates independent erasing owners of received chip evidence.
#[derive(Clone)]
pub struct SecurityInfoRecord {
    raw: SensitiveBytes,
}
impl SecurityInfoRecord {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        SecurityInfoView::parse(raw)?;
        Ok(Self { raw: copy(raw)? })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<SecurityInfoView<'_>, Reason> {
        SecurityInfoView::parse(&self.raw)
    }
    pub fn new(oid_value: &[u8], required: &[u8], optional: Option<&[u8]>) -> Result<Self, Reason> {
        let oid = crate::parsing::asn1::encode_value(
            crate::parsing::asn1::Tag::new(
                crate::parsing::asn1::TagClass::Universal,
                6,
                crate::parsing::asn1::TagForm::Primitive,
            )
            .map_err(|_| Reason::Structure)?,
            oid_value,
        )
        .map_err(|_| Reason::Der)?;
        let size = oid
            .len()
            .checked_add(required.len())
            .and_then(|n| n.checked_add(optional.map_or(0, <[u8]>::len)))
            .ok_or(Reason::Arithmetic)?;
        let mut body = allocate(size)?;
        body.extend_from_slice(&oid);
        body.extend_from_slice(required);
        if let Some(optional) = optional {
            body.extend_from_slice(optional);
        }
        let raw = crate::dg::encoding::encode_lds_envelope(0x30, &body).map_err(|_| Reason::Der)?;
        Self::parse(&raw)
    }
}
#[derive(Clone)]
pub struct SecurityInfos {
    raw: SensitiveBytes,
}
impl SecurityInfos {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        Self::from_view(&SecurityInfosView::parse(raw)?)
    }
    pub(in crate::security) fn from_view(view: &SecurityInfosView<'_>) -> Result<Self, Reason> {
        Ok(Self {
            raw: copy(view.raw())?,
        })
    }
    pub fn view(&self) -> Result<SecurityInfosView<'_>, Reason> {
        SecurityInfosView::parse(&self.raw)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn new(entries: &[SecurityInfoRecord]) -> Result<Self, Reason> {
        if entries.len() > super::MAX_SECURITY_INFOS {
            return Err(Reason::Count);
        }
        let mut size = 0_usize;
        for entry in entries {
            size = size
                .checked_add(entry.raw().len())
                .ok_or(Reason::Arithmetic)?;
        }
        let mut body = allocate(size)?;
        for entry in entries {
            body.extend_from_slice(entry.raw());
        }
        let raw = crate::dg::encoding::encode_lds_envelope(0x31, &body).map_err(|_| Reason::Der)?;
        let owner = Self::parse(&raw)?;
        Self::parse(&owner.encode_canonical()?)
    }
    pub fn encode_canonical(&self) -> Result<SensitiveBytes, Reason> {
        let view = self.view()?;
        let mut sorted = Vec::new();
        sorted
            .try_reserve_exact(view.entries().len())
            .map_err(|_| Reason::Allocation)?;
        sorted.extend(view.entries().iter().map(SecurityInfoView::raw));
        sorted.sort_unstable();
        let mut size = 0_usize;
        for bytes in &sorted {
            size = size.checked_add(bytes.len()).ok_or(Reason::Arithmetic)?;
        }
        let mut body = allocate(size)?;
        for bytes in sorted {
            body.extend_from_slice(bytes);
        }
        crate::dg::encoding::encode_lds_envelope(0x31, &body).map_err(|_| Reason::Der)
    }
    pub fn encode_dg14(&self) -> Result<SensitiveBytes, Reason> {
        crate::dg::encoding::encode_lds_envelope(0x6e, &self.encode_canonical()?)
            .map_err(|_| Reason::Der)
    }
}
impl LdsEncode for SecurityInfoRecord {
    type Error = Reason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Reason> {
        self.view()?;
        copy(&self.raw)
    }
}
impl LdsEncode for SecurityInfos {
    type Error = Reason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Reason> {
        self.view()?;
        copy(&self.raw)
    }
}
impl zeroize::Zeroize for SecurityInfoRecord {
    fn zeroize(&mut self) {
        self.raw.clear();
    }
}
impl zeroize::Zeroize for SecurityInfos {
    fn zeroize(&mut self) {
        self.raw.clear();
    }
}
impl zeroize::ZeroizeOnDrop for SecurityInfoRecord {}
impl zeroize::ZeroizeOnDrop for SecurityInfos {}
impl std::fmt::Debug for SecurityInfoRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecurityInfoRecord([REDACTED])")
    }
}
impl std::fmt::Debug for SecurityInfos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecurityInfos([REDACTED])")
    }
}
