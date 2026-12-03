// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    IRIS_IMAGE_HEADER_BYTES, IrisCoordinates, IrisFormat, IrisHeaderView, IrisQuality,
    IrisRotation, IrisUncertainty, MAX_IRIS_RECORD_BYTES,
};
use crate::dg::encoding::LdsEncode;
use crate::errors::IrisErrorReason as R;
use crate::memory::SensitiveBytes;
use crate::models::image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image};

/// Borrowed construction input; the enclosing record validates all metadata.
pub struct IrisImageInput<'a> {
    pub header: &'a [u8; IRIS_IMAGE_HEADER_BYTES],
    pub payload: &'a [u8],
}
pub struct IrisImageView<'a> {
    raw: &'a [u8],
    header: &'a [u8; IRIS_IMAGE_HEADER_BYTES],
}
impl<'a> IrisImageView<'a> {
    pub fn parse(raw: &'a [u8], record: &IrisHeaderView<'_>) -> Result<Self, R> {
        if raw.len() > MAX_IRIS_RECORD_BYTES {
            return Err(R::TooLarge);
        }
        let header = <&[u8; IRIS_IMAGE_HEADER_BYTES]>::try_from(
            raw.get(..IRIS_IMAGE_HEADER_BYTES).ok_or(R::Truncated)?,
        )
        .map_err(|_| R::Truncated)?;
        let size = usize::try_from(u32::from_be_bytes([
            header[7], header[8], header[9], header[10],
        ]))
        .map_err(|_| R::Arithmetic)?;
        let available = raw
            .len()
            .checked_sub(IRIS_IMAGE_HEADER_BYTES)
            .ok_or(R::Arithmetic)?;
        if size != available || size == 0 {
            return Err(R::ImageLength);
        }
        let image = Self { raw, header };
        if image.number() == 0 {
            return Err(R::Sequence);
        }
        image.quality()?;
        let rotation = image.rotation();
        let uncertainty = image.uncertainty()?;
        // ISO/IEC 19794-6:2005 table 4 carries signed angle units, with a
        // distinct 0xffff sentinel. Polar images carry the correction uncertainty.
        if record.coordinates() == IrisCoordinates::Polar && rotation != IrisRotation::Unspecified {
            return Err(R::Rotation);
        }
        if record.coordinates() == IrisCoordinates::Rectilinear
            && rotation == IrisRotation::Unspecified
            && uncertainty != IrisUncertainty::Unspecified
        {
            return Err(R::Rotation);
        }
        identify(image.image_bytes(), record)?;
        Ok(image)
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn header(&self) -> &'a [u8; IRIS_IMAGE_HEADER_BYTES] {
        self.header
    }
    pub fn image_bytes(&self) -> &'a [u8] {
        &self.raw[IRIS_IMAGE_HEADER_BYTES..]
    }
    pub fn number(&self) -> u16 {
        u16::from_be_bytes([self.header[0], self.header[1]])
    }
    pub fn quality(&self) -> Result<IrisQuality, R> {
        self.header[2].try_into()
    }
    pub fn quality_code(&self) -> u8 {
        self.header[2]
    }
    pub fn rotation(&self) -> IrisRotation {
        IrisRotation::from_bytes([self.header[3], self.header[4]])
    }
    pub fn uncertainty(&self) -> Result<IrisUncertainty, R> {
        IrisUncertainty::from_bytes([self.header[5], self.header[6]])
    }
    /// Explicit bounded framing/header inspection, without entropy/pixel decoding.
    /// The supplied record context must be the one containing this image.
    pub fn inspect(
        &self,
        record: &IrisHeaderView<'_>,
        policy: ImageInspectionPolicy,
    ) -> Result<ImageInspection, R> {
        // Revalidate the context instead of trusting a caller-provided association.
        Self::parse(self.raw, record)?;
        let format = record.format()?;
        if record.coordinates() != IrisCoordinates::Rectilinear
            || !matches!(
                format,
                IrisFormat::MonoJpeg
                    | IrisFormat::RgbJpeg
                    | IrisFormat::MonoJpeg2000
                    | IrisFormat::RgbJpeg2000
            )
            || record.depth().is_some_and(|v| v.get() != 8)
        {
            return Err(R::UnsupportedInspection);
        }
        let result = inspect_image(self.image_bytes(), policy).map_err(R::Inspection)?;
        if record
            .width()
            .is_some_and(|v| u32::from(v.get()) != result.width())
            || record
                .height()
                .is_some_and(|v| u32::from(v.get()) != result.height())
            || result.components() != format.components()
        {
            return Err(R::ImageHeaderMismatch);
        }
        Ok(result)
    }
}
fn identify(bytes: &[u8], record: &IrisHeaderView<'_>) -> Result<(), R> {
    let format = record.format()?;
    let valid = match format {
        IrisFormat::MonoRaw | IrisFormat::RgbRaw => {
            // ISO/IEC 19794-6:2005 6.2.2 defines byte-aligned samples with
            // network byte order. This layer does not infer polar segmentation.
            let pixels = usize::from(record.width().ok_or(R::Dimensions)?.get())
                .checked_mul(usize::from(record.height().ok_or(R::Dimensions)?.get()))
                .ok_or(R::Arithmetic)?;
            let sample = usize::from(record.depth().ok_or(R::Depth)?.get())
                .checked_add(7)
                .and_then(|v| v.checked_div(8))
                .ok_or(R::Arithmetic)?;
            let size = pixels
                .checked_mul(usize::from(format.components()))
                .and_then(|v| v.checked_mul(sample))
                .ok_or(R::Arithmetic)?;
            if bytes.len() != size {
                return Err(R::ImageLength);
            }
            true
        }
        IrisFormat::MonoJpeg | IrisFormat::RgbJpeg => {
            bytes.starts_with(&[0xff, 0xd8, 0xff]) && !bytes.starts_with(&[0xff, 0xd8, 0xff, 0xf7])
        }
        IrisFormat::MonoJpegLs | IrisFormat::RgbJpegLs => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        IrisFormat::MonoJpeg2000 | IrisFormat::RgbJpeg2000 => {
            bytes.starts_with(&[0xff, 0x4f, 0xff, 0x51])
                || bytes.starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ', 13, 10, 135, 10])
        }
    };
    if !valid {
        return Err(R::ImageEncoding);
    }
    Ok(())
}
impl LdsEncode for IrisImageView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        super::record::copy(self.raw)
    }
}
impl std::fmt::Debug for IrisImageInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisImageInput([REDACTED])")
    }
}
impl std::fmt::Debug for IrisImageView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisImageView([REDACTED])")
    }
}
