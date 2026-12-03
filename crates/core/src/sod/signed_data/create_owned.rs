// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CmsErrorReason as Reason, MAX_CMS_BYTES, SignedDataView};
use crate::dg::encoding::LdsEncode;
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;
pub(crate) fn copy(raw: &[u8]) -> Result<SensitiveBytes, Reason> {
    if raw.len() > MAX_CMS_BYTES {
        return Err(Reason::Size);
    }
    let mut protected = Zeroizing::new(Vec::new());
    protected
        .try_reserve_exact(raw.len())
        .map_err(|_| Reason::Allocation)?;
    protected.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *protected)))
}
// Cloning creates an independent erasing owner; no unprotected staging is kept.
#[derive(Clone)]
pub struct SignedData {
    raw: SensitiveBytes,
}
impl SignedData {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        SignedDataView::parse(raw)?;
        Ok(Self { raw: copy(raw)? })
    }
    pub fn parse_sod(raw: &[u8]) -> Result<Self, Reason> {
        if raw.len() > crate::memory::MAX_SOD_LEN {
            return Err(Reason::Size);
        }
        let root = crate::parsing::ber_tlv::parse_tlv_exact(raw).map_err(|_| Reason::Der)?;
        if root.tag != 0x77 {
            return Err(Reason::ContentType);
        }
        let owner = Self::parse(root.value)?;
        if owner.view()?.content_type() == super::CmsContentType::CardSecurity {
            return Err(Reason::ContentType);
        }
        Ok(owner)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<SignedDataView<'_>, Reason> {
        SignedDataView::parse(&self.raw)
    }
    pub fn encode_sod(&self) -> Result<SensitiveBytes, Reason> {
        if self.view()?.content_type() == super::CmsContentType::CardSecurity {
            return Err(Reason::ContentType);
        }
        let encoded =
            crate::dg::encoding::encode_lds_envelope(0x77, &self.raw).map_err(|_| Reason::Size)?;
        if encoded.len() > crate::memory::MAX_SOD_LEN {
            return Err(Reason::Size);
        }
        Ok(encoded)
    }
}
impl LdsEncode for SignedData {
    type Error = Reason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Reason> {
        self.view()?;
        copy(&self.raw)
    }
}
impl zeroize::Zeroize for SignedData {
    fn zeroize(&mut self) {
        self.raw.clear();
    }
}
impl zeroize::ZeroizeOnDrop for SignedData {}
impl std::fmt::Debug for SignedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedData([REDACTED])")
    }
}
