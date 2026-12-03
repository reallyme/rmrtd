// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::PrimitiveErrorReason as Reason;
use rmrtd_types::SensitiveBytes;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingBlock {
    Des8,
    Aes16,
}
impl PaddingBlock {
    pub fn bytes(self) -> usize {
        match self {
            Self::Des8 => 8,
            Self::Aes16 => 16,
        }
    }
}
pub fn pad_method2(raw: &[u8], block: PaddingBlock) -> Result<SensitiveBytes, Reason> {
    let padding = block
        .bytes()
        .checked_sub(raw.len() % block.bytes())
        .ok_or(Reason::Arithmetic)?;
    let length = raw.len().checked_add(padding).ok_or(Reason::Arithmetic)?;
    let mut out = super::octets::buffer(length)?;
    out.extend_from_slice(raw);
    out.push(0x80);
    out.resize(length, 0);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
/// ISO 9797-1 method 2 appends a mandatory 80 followed by zero or more 00.
/// This validates representation only; callers authenticate ciphertext first.
pub fn unpad_method2(raw: &[u8], block: PaddingBlock) -> Result<&[u8], Reason> {
    if raw.len() > super::MAX_PRIMITIVE_BYTES {
        return Err(Reason::Size);
    }
    if raw.is_empty() || !raw.len().is_multiple_of(block.bytes()) {
        return Err(Reason::Length);
    }
    let delimiter = raw
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(Reason::Padding)?;
    if raw[delimiter] != 0x80 {
        return Err(Reason::Padding);
    }
    Ok(&raw[..delimiter])
}
