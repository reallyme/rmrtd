// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FINGER_IMAGE_HEADER_BYTES, FingerCompression, FingerImpression, FingerPositionCode,
    FingerQuality, MAX_FINGER_DIMENSION, MAX_FINGER_PIXELS, MAX_FINGER_RECORD_BYTES,
};
use crate::dg::encoding::LdsEncode;
use crate::errors::FingerErrorReason as R;
use crate::memory::SensitiveBytes;
use crate::models::image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image};
use zeroize::Zeroizing;

pub struct FingerImageView<'a> {
    raw: &'a [u8],
    header: &'a [u8; FINGER_IMAGE_HEADER_BYTES],
    compression: FingerCompression,
    depth: u8,
}
impl<'a> FingerImageView<'a> {
    pub fn parse(raw: &'a [u8], compression: FingerCompression, depth: u8) -> Result<Self, R> {
        if raw.len() > MAX_FINGER_RECORD_BYTES {
            return Err(R::TooLarge);
        }
        if !(1..=16).contains(&depth) {
            return Err(R::Depth);
        }
        let header = <&[u8; FINGER_IMAGE_HEADER_BYTES]>::try_from(
            raw.get(..FINGER_IMAGE_HEADER_BYTES).ok_or(R::Truncated)?,
        )
        .map_err(|_| R::Truncated)?;
        let size = usize::try_from(u32::from_be_bytes([
            header[0], header[1], header[2], header[3],
        ]))
        .map_err(|_| R::Arithmetic)?;
        // ISO/IEC 19794-4:2005 8.3.2 includes this header in its own length.
        if size != raw.len() {
            return Err(R::ImageLength);
        }
        let image = Self {
            raw,
            header,
            compression,
            depth,
        };
        image.position()?;
        image.quality()?;
        image.impression()?;
        if image.view_count() == 0
            || image.view_number() == 0
            || image.view_number() > image.view_count()
        {
            return Err(R::Views);
        }
        if header[13] != 0 {
            return Err(R::Reserved);
        }
        let width = image.width();
        let height = image.height();
        if width == 0 || height == 0 {
            return Err(R::Dimensions);
        }
        let pixels = usize::from(width)
            .checked_mul(usize::from(height))
            .ok_or(R::Arithmetic)?;
        if width > MAX_FINGER_DIMENSION
            || height > MAX_FINGER_DIMENSION
            || pixels > MAX_FINGER_PIXELS
        {
            return Err(R::DimensionLimit);
        }
        identify(image.image_bytes(), compression, depth, pixels)?;
        Ok(image)
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn image_bytes(&self) -> &'a [u8] {
        &self.raw[FINGER_IMAGE_HEADER_BYTES..]
    }
    pub fn position(&self) -> Result<FingerPositionCode, R> {
        self.header[4].try_into()
    }
    pub fn view_count(&self) -> u8 {
        self.header[5]
    }
    pub fn view_number(&self) -> u8 {
        self.header[6]
    }
    pub fn quality(&self) -> Result<FingerQuality, R> {
        self.header[7].try_into()
    }
    pub fn quality_code(&self) -> u8 {
        self.header[7]
    }
    pub fn impression(&self) -> Result<FingerImpression, R> {
        self.header[8].try_into()
    }
    pub fn impression_code(&self) -> u8 {
        self.header[8]
    }
    pub fn width(&self) -> u16 {
        u16::from_be_bytes([self.header[9], self.header[10]])
    }
    pub fn height(&self) -> u16 {
        u16::from_be_bytes([self.header[11], self.header[12]])
    }
    pub fn compression(&self) -> FingerCompression {
        self.compression
    }
    pub fn depth(&self) -> u8 {
        self.depth
    }
    /// Explicit JPEG/JPEG2000 framing/header inspection; no pixel decoding.
    /// Other encodings require a separately configured decoder/inspection adapter.
    pub fn inspect(&self, policy: ImageInspectionPolicy) -> Result<ImageInspection, R> {
        if !matches!(
            self.compression,
            FingerCompression::Jpeg | FingerCompression::Jpeg2000
        ) || self.depth != 8
        {
            return Err(R::UnsupportedInspection);
        }
        let report = inspect_image(self.image_bytes(), policy).map_err(R::Inspection)?;
        if report.width() != u32::from(self.width())
            || report.height() != u32::from(self.height())
            || report.components() != 1
        {
            return Err(R::ImageHeaderMismatch);
        }
        Ok(report)
    }
}
fn identify(bytes: &[u8], encoding: FingerCompression, depth: u8, pixels: usize) -> Result<(), R> {
    // Parsing validates the declared record and identifies compressed evidence.
    // This does not validate entropy, codec certification or decoded pixels.
    if bytes.is_empty() {
        return Err(R::ImageLength);
    }
    let valid = match encoding {
        FingerCompression::Raw | FingerCompression::Packed => {
            let size = if encoding == FingerCompression::Packed {
                pixels
                    .checked_mul(usize::from(depth))
                    .and_then(|v| v.checked_add(7))
                    .and_then(|v| v.checked_div(8))
                    .ok_or(R::Arithmetic)?
            } else {
                pixels
                    .checked_mul(if depth > 8 { 2 } else { 1 })
                    .ok_or(R::Arithmetic)?
            };
            if bytes.len() != size {
                return Err(R::ImageLength);
            }
            if encoding == FingerCompression::Raw {
                let maximum = 1u32
                    .checked_shl(u32::from(depth))
                    .and_then(|v| v.checked_sub(1))
                    .ok_or(R::Arithmetic)?;
                // ISO/IEC 19794-4:2005 8.2.14 requires unpacked values right-justified.
                let invalid = if depth > 8 {
                    bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .any(|v| u32::from(u16::from_be_bytes(*v)) > maximum)
                } else {
                    bytes.iter().any(|v| u32::from(*v) > maximum)
                };
                if invalid {
                    return Err(R::PixelValue);
                }
            }
            true
        }
        FingerCompression::Wsq => {
            if depth != 8 {
                return Err(R::Depth);
            }
            bytes.starts_with(&[0xff, 0xa0])
        }
        FingerCompression::Jpeg => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        FingerCompression::Jpeg2000 => {
            bytes.starts_with(&[0xff, 0x4f, 0xff, 0x51])
                || bytes.starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ', 13, 10, 135, 10])
        }
        FingerCompression::Png => bytes.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]),
    };
    if !valid {
        return Err(R::ImageEncoding);
    }
    Ok(())
}
pub struct FingerImage {
    raw: SensitiveBytes,
    compression: FingerCompression,
    depth: u8,
}
impl FingerImage {
    pub fn parse(raw: &[u8], compression: FingerCompression, depth: u8) -> Result<Self, R> {
        FingerImageView::parse(raw, compression, depth)?;
        Ok(Self {
            raw: copy(raw)?,
            compression,
            depth,
        })
    }
    /// The complete fourteen-byte metadata header is validated after replacing
    /// its derived length. The caller supplies no unvalidated object cast.
    pub fn new(
        header: &[u8; FINGER_IMAGE_HEADER_BYTES],
        payload: &[u8],
        compression: FingerCompression,
        depth: u8,
    ) -> Result<Self, R> {
        let size = FINGER_IMAGE_HEADER_BYTES
            .checked_add(payload.len())
            .ok_or(R::Arithmetic)?;
        let mut raw = allocate(size)?;
        raw.extend_from_slice(
            &u32::try_from(size)
                .map_err(|_| R::Arithmetic)?
                .to_be_bytes(),
        );
        raw.extend_from_slice(&header[4..]);
        raw.extend_from_slice(payload);
        FingerImageView::parse(&raw, compression, depth)?;
        Ok(Self {
            raw: SensitiveBytes::from_vec(std::mem::take(&mut *raw)),
            compression,
            depth,
        })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<FingerImageView<'_>, R> {
        FingerImageView::parse(&self.raw, self.compression, self.depth)
    }
}
impl Drop for FingerImage {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.depth)
    }
}
impl zeroize::ZeroizeOnDrop for FingerImage {}
impl LdsEncode for FingerImage {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(&self.raw)
    }
}
pub(super) fn allocate(size: usize) -> Result<Zeroizing<Vec<u8>>, R> {
    if size > MAX_FINGER_RECORD_BYTES {
        return Err(R::TooLarge);
    }
    // Reserve once, before sensitive bytes arrive; never free an uncleared growth buffer.
    let mut raw = Zeroizing::new(Vec::new());
    raw.try_reserve_exact(size).map_err(|_| R::Allocation)?;
    Ok(raw)
}
pub(super) fn copy(bytes: &[u8]) -> Result<SensitiveBytes, R> {
    let mut raw = allocate(bytes.len())?;
    raw.extend_from_slice(bytes);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *raw)))
}
impl std::fmt::Debug for FingerImageView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerImageView([REDACTED])")
    }
}
impl std::fmt::Debug for FingerImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerImage([REDACTED])")
    }
}
