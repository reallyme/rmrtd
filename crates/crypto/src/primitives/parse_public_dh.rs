// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PrimitiveErrorReason as Reason, PublicKeyAlgorithm, PublicKeyInfoView};
/// Borrowed PKCS #3 or X9.42 public parameters; mathematical validation is separate.
pub struct DhPublicParametersView<'a> {
    pub p: &'a [u8],
    pub g: &'a [u8],
    pub q: Option<&'a [u8]>,
    pub j: Option<&'a [u8]>,
}
fn positive(raw: &[u8]) -> Result<(&[u8], &[u8]), Reason> {
    let (tag, value, end) = super::der::read(raw)?;
    if tag != 2 {
        return Err(Reason::Domain);
    }
    let value = super::der::positive(value)?;
    if value.is_empty() {
        return Err(Reason::Domain);
    }
    Ok((value, raw.get(end..).ok_or(Reason::Der)?))
}
impl<'a> PublicKeyInfoView<'a> {
    pub fn dh_parameters(&self) -> Result<DhPublicParametersView<'a>, Reason> {
        if self.algorithm() != PublicKeyAlgorithm::Dh {
            return Err(Reason::PublicKey);
        }
        let top = super::der::exact(self.raw(), 48)?;
        let (_, algorithm, _) = super::der::read(top)?;
        let (_, oid, _) = super::der::read(algorithm)?;
        let x942 = oid == [42, 134, 72, 206, 62, 2, 1];
        let raw = super::der::exact(self.parameters().ok_or(Reason::Domain)?, 48)?;
        let (p, raw) = positive(raw)?;
        let (g, mut raw) = positive(raw)?;
        let mut q = None;
        let mut j = None;
        if x942 {
            let (value, tail) = positive(raw)?;
            q = Some(value);
            raw = tail;
            if raw.first() == Some(&2) {
                let (value, tail) = positive(raw)?;
                j = Some(value);
                raw = tail;
            }
            if !raw.is_empty() {
                let validation = super::der::exact(raw, 48)?;
                let (tag, seed, end) = super::der::read(validation)?;
                if tag != 3 {
                    return Err(Reason::Domain);
                }
                super::der::bit_string(seed)?;
                let counter = super::der::exact(validation.get(end..).ok_or(Reason::Der)?, 2)?;
                super::der::positive(counter)?;
                raw = &[];
            }
        } else if !raw.is_empty() {
            let (length, tail) = positive(raw)?;
            // Local representation cap for PKCS #3's privateValueLength metadata.
            if length.len() > 4 {
                return Err(Reason::Domain);
            }
            raw = tail;
        }
        if !raw.is_empty() {
            return Err(Reason::Der);
        }
        let value = super::der::positive(super::der::exact(self.key_bits(), 2)?)?;
        if value.is_empty() {
            return Err(Reason::PublicKey);
        }
        Ok(DhPublicParametersView { p, g, q, j })
    }
}
