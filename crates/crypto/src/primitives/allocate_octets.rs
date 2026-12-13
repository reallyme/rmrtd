// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MAX_INTEGER_BYTES, MAX_PRIMITIVE_BYTES, PrimitiveErrorReason as Reason};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;
pub(crate) fn copy(raw: &[u8]) -> Result<SensitiveBytes, Reason> {
    let mut out = buffer(raw.len())?;
    out.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
pub(crate) fn buffer(length: usize) -> Result<Zeroizing<Vec<u8>>, Reason> {
    if length > MAX_PRIMITIVE_BYTES {
        return Err(Reason::Size);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(length)
        .map_err(|_| Reason::Allocation)?;
    Ok(out)
}
pub fn trim_leading_zeroes(raw: &[u8]) -> &[u8] {
    let first = raw.iter().position(|byte| *byte != 0).unwrap_or(raw.len());
    &raw[first..]
}
pub struct UnsignedIntegerView<'a> {
    raw: &'a [u8],
}
impl<'a> UnsignedIntegerView<'a> {
    pub fn from_octets(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_INTEGER_BYTES {
            return Err(Reason::Size);
        }
        Ok(Self {
            raw: trim_leading_zeroes(raw),
        })
    }
    pub fn from_range(raw: &'a [u8], offset: usize, length: usize) -> Result<Self, Reason> {
        let end = offset.checked_add(length).ok_or(Reason::Arithmetic)?;
        Self::from_octets(raw.get(offset..end).ok_or(Reason::Length)?)
    }
    pub fn significant(&self) -> &'a [u8] {
        self.raw
    }
    pub fn is_zero(&self) -> bool {
        self.raw.is_empty()
    }
    pub fn bit_length(&self) -> Result<usize, Reason> {
        let Some(first) = self.raw.first() else {
            return Ok(0);
        };
        self.raw
            .len()
            .checked_mul(8)
            .and_then(|n| n.checked_sub(usize::try_from(first.leading_zeros()).ok()?))
            .ok_or(Reason::Arithmetic)
    }
    /// RFC 8017 4.1 and BSI TR-03111 3.1.2 reject integer overflow.
    pub fn to_fixed(&self, width: usize) -> Result<SensitiveBytes, Reason> {
        align_unsigned(self.raw, width)
    }
    pub fn to_minimal(&self) -> Result<SensitiveBytes, Reason> {
        copy(if self.is_zero() { &[0] } else { self.raw })
    }
}
pub fn align_unsigned(raw: &[u8], width: usize) -> Result<SensitiveBytes, Reason> {
    if raw.len() > MAX_INTEGER_BYTES || width > MAX_INTEGER_BYTES {
        return Err(Reason::Size);
    }
    let raw = trim_leading_zeroes(raw);
    let start = width.checked_sub(raw.len()).ok_or(Reason::Width)?;
    let mut out = buffer(width)?;
    out.resize(start, 0);
    out.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
/// Partition borrowed bytes; empty evidence yields no segments. No PII is copied.
pub fn partition(raw: &[u8], size: usize) -> Result<Vec<&[u8]>, Reason> {
    const MAX_SEGMENTS: usize = 4096;
    if raw.len() > MAX_PRIMITIVE_BYTES {
        return Err(Reason::Size);
    }
    if size == 0 {
        return Err(Reason::Length);
    }
    let count = (raw.len() / size)
        .checked_add(usize::from(!raw.len().is_multiple_of(size)))
        .ok_or(Reason::Arithmetic)?;
    if count > MAX_SEGMENTS {
        return Err(Reason::Size);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(count)
        .map_err(|_| Reason::Allocation)?;
    out.extend(raw.chunks(size));
    Ok(out)
}
impl std::fmt::Debug for UnsignedIntegerView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnsignedIntegerView([REDACTED])")
    }
}
