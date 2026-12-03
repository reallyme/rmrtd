// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    IRIS_IMAGE_HEADER_BYTES, IRIS_SUBTYPE_BYTES, IrisHeaderView, IrisImageInput, IrisImageView,
    MAX_IRIS_IMAGES,
};
use crate::dg::biometric::Side;
use crate::dg::encoding::LdsEncode;
use crate::errors::IrisErrorReason as R;
use crate::memory::SensitiveBytes;

pub struct IrisSubtypeInput<'a> {
    pub eye: Side,
    pub images: &'a [IrisImageInput<'a>],
}
pub struct IrisSubtypeView<'a> {
    raw: &'a [u8],
    images: Vec<IrisImageView<'a>>,
}
impl<'a> IrisSubtypeView<'a> {
    pub fn parse(raw: &'a [u8], header: &IrisHeaderView<'_>) -> Result<Self, R> {
        if raw.len() > super::MAX_IRIS_RECORD_BYTES {
            return Err(R::TooLarge);
        }
        let (view, tail) = Self::prefix(raw, header)?;
        if !tail.is_empty() {
            return Err(R::ImageCount);
        }
        Ok(view)
    }
    pub(super) fn prefix(
        raw: &'a [u8],
        header: &IrisHeaderView<'_>,
    ) -> Result<(Self, &'a [u8]), R> {
        let prefix = <&[u8; IRIS_SUBTYPE_BYTES]>::try_from(
            raw.get(..IRIS_SUBTYPE_BYTES).ok_or(R::Truncated)?,
        )
        .map_err(|_| R::Truncated)?;
        eye(prefix[0])?;
        let count = usize::from(u16::from_be_bytes([prefix[1], prefix[2]]));
        if count == 0 {
            return Err(R::ImageCount);
        }
        if count > MAX_IRIS_IMAGES {
            return Err(R::ImageLimit);
        }
        let minimum = count
            .checked_mul(IRIS_IMAGE_HEADER_BYTES)
            .and_then(|v| v.checked_add(IRIS_SUBTYPE_BYTES))
            .ok_or(R::Arithmetic)?;
        if minimum > raw.len() {
            return Err(R::ImageCount);
        }
        let mut images = Vec::new();
        images.try_reserve_exact(count).map_err(|_| R::Allocation)?;
        let mut remaining = raw.get(IRIS_SUBTYPE_BYTES..).ok_or(R::Truncated)?;
        for _ in 0..count {
            let h = remaining
                .get(..IRIS_IMAGE_HEADER_BYTES)
                .ok_or(R::Truncated)?;
            let payload = usize::try_from(u32::from_be_bytes([h[7], h[8], h[9], h[10]]))
                .map_err(|_| R::Arithmetic)?;
            // Bound received evidence before adding its header, so a hostile
            // u32 length has the same truncated outcome on 32- and 64-bit hosts.
            let available = remaining
                .len()
                .checked_sub(IRIS_IMAGE_HEADER_BYTES)
                .ok_or(R::Arithmetic)?;
            if payload > available {
                return Err(R::Truncated);
            }
            let size = payload
                .checked_add(IRIS_IMAGE_HEADER_BYTES)
                .ok_or(R::Arithmetic)?;
            let image = IrisImageView::parse(remaining.get(..size).ok_or(R::Truncated)?, header)?;
            // ISO/IEC 19794-6:2005 table 4 numbers each image within its eye.
            // The local count bound makes this duplicate check resource-bounded.
            if usize::from(image.number()) > count
                || images
                    .iter()
                    .any(|v: &IrisImageView<'_>| v.number() == image.number())
            {
                return Err(R::Sequence);
            }
            images.push(image);
            remaining = remaining.get(size..).ok_or(R::Truncated)?;
        }
        let used = raw
            .len()
            .checked_sub(remaining.len())
            .ok_or(R::Arithmetic)?;
        Ok((
            Self {
                raw: raw.get(..used).ok_or(R::Truncated)?,
                images,
            },
            remaining,
        ))
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn eye(&self) -> Result<Side, R> {
        eye(*self.raw.first().ok_or(R::Truncated)?)
    }
    pub fn images(&self) -> &[IrisImageView<'a>] {
        &self.images
    }
}
pub(super) fn eye(value: u8) -> Result<Side, R> {
    match value {
        0 => Ok(Side::Unspecified),
        1 => Ok(Side::Right),
        2 => Ok(Side::Left),
        _ => Err(R::Eye),
    }
}
pub(super) fn eye_code(value: Side) -> u8 {
    match value {
        Side::Unspecified => 0,
        Side::Right => 1,
        Side::Left => 2,
    }
}
impl LdsEncode for IrisSubtypeView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        super::record::copy(self.raw)
    }
}
impl std::fmt::Debug for IrisSubtypeView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisSubtypeView([REDACTED])")
    }
}
impl std::fmt::Debug for IrisSubtypeInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisSubtypeInput([REDACTED])")
    }
}
