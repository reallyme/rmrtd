// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FINGER_HEADER_BYTES, FINGER_IMAGE_HEADER_BYTES, FingerHeaderView, FingerImage, FingerImageView,
    MAX_FINGER_RECORD_BYTES,
    image::{allocate, copy},
};
use crate::dg::encoding::LdsEncode;
use crate::errors::FingerErrorReason as R;
use crate::memory::SensitiveBytes;

pub struct FingerRecordView<'a> {
    raw: &'a [u8],
    header: FingerHeaderView<'a>,
    images: Vec<FingerImageView<'a>>,
}
impl<'a> FingerRecordView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, R> {
        if raw.len() > MAX_FINGER_RECORD_BYTES {
            return Err(R::TooLarge);
        }
        let header = FingerHeaderView::parse(raw.get(..FINGER_HEADER_BYTES).ok_or(R::Truncated)?)?;
        let length = usize::try_from(header.record_length()).map_err(|_| R::RecordLength)?;
        if length != raw.len() {
            return Err(R::RecordLength);
        }
        let count = usize::from(header.image_count());
        let minimum = count
            .checked_mul(FINGER_IMAGE_HEADER_BYTES)
            .and_then(|n| n.checked_add(FINGER_HEADER_BYTES))
            .ok_or(R::Arithmetic)?;
        if minimum > raw.len() {
            return Err(R::ImageCount);
        }
        let mut images = Vec::new();
        images.try_reserve_exact(count).map_err(|_| R::Allocation)?;
        let mut remainder = raw.get(FINGER_HEADER_BYTES..).ok_or(R::Truncated)?;
        for _ in 0..count {
            let prefix = <&[u8; 4]>::try_from(remainder.get(..4).ok_or(R::Truncated)?)
                .map_err(|_| R::Truncated)?;
            let size = usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| R::Arithmetic)?;
            if size < FINGER_IMAGE_HEADER_BYTES {
                return Err(R::ImageLength);
            }
            let bytes = remainder.get(..size).ok_or(R::Truncated)?;
            images.push(FingerImageView::parse(
                bytes,
                header.compression()?,
                header.depth(),
            )?);
            remainder = remainder.get(size..).ok_or(R::Truncated)?;
        }
        if !remainder.is_empty() {
            return Err(R::ImageCount);
        }
        check_views(&images)?;
        Ok(Self {
            raw,
            header,
            images,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn header(&self) -> &FingerHeaderView<'a> {
        &self.header
    }
    pub fn images(&self) -> &[FingerImageView<'a>] {
        &self.images
    }
    /// ICAO 9303-10 table 49 uses a digit selector, not independent digit flags.
    /// A multi-image descriptor can retain only selectors shared by every image.
    pub fn cbeff_subtype_code(&self) -> Result<u8, R> {
        let first = self
            .images
            .first()
            .ok_or(R::ImageCount)?
            .position()?
            .cbeff_code();
        let mut side = first & 3;
        let mut digit = first & 0x1c;
        for image in &self.images {
            let code = image.position()?.cbeff_code();
            if code & 3 != side {
                side = 0;
            }
            if code & 0x1c != digit {
                digit = 0;
            }
        }
        Ok(side | digit)
    }
}
fn check_views(images: &[FingerImageView<'_>]) -> Result<(), R> {
    // ISO/IEC 19794-4:2005 8.3.4–8.3.5 identify each view of a position.
    // Reject ambiguous duplicate position/view pairs, including unspecified positions.
    for (index, image) in images.iter().enumerate() {
        let position = image.position()?;
        let mut count = 0usize;
        for (other_index, other) in images.iter().enumerate() {
            if other.position()? == position {
                count = count.checked_add(1).ok_or(R::Arithmetic)?;
                if other.view_count() != image.view_count()
                    || (index != other_index && other.view_number() == image.view_number())
                {
                    return Err(R::Views);
                }
            }
        }
        if count != usize::from(image.view_count()) {
            return Err(R::Views);
        }
    }
    Ok(())
}
/// Owns received FIR bytes. No implicit clone or identity-bearing rendering.
///
/// ```compile_fail
/// use rmrtd_core::models::finger_record::FingerRecord;
/// fn duplicate(record:FingerRecord){let _=record.clone();}
/// ```
///
/// ```compile_fail
/// use rmrtd_core::models::finger_record::FingerRecord;
/// fn outlive(record:FingerRecord){let view=record.view();drop(record);drop(view);}
/// ```
pub struct FingerRecord {
    raw: SensitiveBytes,
}
impl FingerRecord {
    pub fn parse(raw: &[u8]) -> Result<Self, R> {
        FingerRecordView::parse(raw)?;
        Ok(Self { raw: copy(raw)? })
    }
    pub fn new(header: &[u8; FINGER_HEADER_BYTES], images: &[FingerImage]) -> Result<Self, R> {
        let count = u8::try_from(images.len()).map_err(|_| R::ImageCount)?;
        if count == 0 {
            return Err(R::ImageCount);
        }
        let mut size = FINGER_HEADER_BYTES;
        for image in images {
            size = size.checked_add(image.raw().len()).ok_or(R::Arithmetic)?;
        }
        let mut raw = allocate(size)?;
        raw.extend_from_slice(&header[..8]);
        let length = u64::try_from(size)
            .map_err(|_| R::Arithmetic)?
            .to_be_bytes();
        raw.extend_from_slice(&length[2..]);
        raw.extend_from_slice(&header[14..18]);
        raw.push(count);
        raw.extend_from_slice(&header[19..]);
        let parameters = FingerHeaderView::parse(&raw)?;
        for image in images {
            let view = image.view()?;
            if view.compression() != parameters.compression()? || view.depth() != parameters.depth()
            {
                return Err(R::Compression);
            }
        }
        for image in images {
            raw.extend_from_slice(image.raw());
        }
        FingerRecordView::parse(&raw)?;
        Ok(Self {
            raw: SensitiveBytes::from_vec(std::mem::take(&mut *raw)),
        })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<FingerRecordView<'_>, R> {
        FingerRecordView::parse(&self.raw)
    }
}
impl zeroize::ZeroizeOnDrop for FingerRecord {}
impl LdsEncode for FingerRecord {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(&self.raw)
    }
}
impl std::fmt::Debug for FingerRecordView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerRecordView([REDACTED])")
    }
}
impl std::fmt::Debug for FingerRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerRecord([REDACTED])")
    }
}
