// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{IrisBlockKind as K, IrisCodeView, IrisFieldName as N, IrisNode};
use crate::dg::biometric::Side;
use crate::errors::{CommonBiometricErrorReason as C, ModernIrisErrorReason as R};
use crate::models::{
    ImageMimeType,
    image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image},
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModernIrisImageFormat {
    Pgm,
    Ppm,
    Png,
    Jpeg2000Lossless,
    Jpeg2000Lossy,
}
pub struct ModernIrisImageView<'v, 'a> {
    node: &'v IrisNode<'a>,
    format: &'v IrisCodeView<'a>,
    bytes: &'a [u8],
}
impl<'v, 'a> ModernIrisImageView<'v, 'a> {
    pub(super) fn from_node(node: &'v IrisNode<'a>) -> Result<Self, R> {
        if node.kind() != K::Representation {
            return Err(C::Tag.into());
        }
        Ok(Self {
            node,
            format: node.code(N::ImageFormat).ok_or(C::MissingField)?,
            bytes: node.octets(N::ImageBytes).ok_or(C::MissingField)?,
        })
    }
    pub fn node(&self) -> &'v IrisNode<'a> {
        self.node
    }
    pub fn image_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn format_code(&self) -> &'v IrisCodeView<'a> {
        self.format
    }
    pub fn bit_depth(&self) -> Result<u32, R> {
        self.node
            .unsigned(N::BitDepth)
            .ok_or(C::MissingField.into())
    }
    pub fn eye(&self) -> Result<Side, R> {
        match self.node.code(N::EyeLabel).and_then(|v| v.numeric_code()) {
            Some(0) => Ok(Side::Unspecified),
            Some(1) => Ok(Side::Right),
            Some(2) => Ok(Side::Left),
            _ => Err(R::Subtype),
        }
    }
    pub fn format(&self) -> Option<ModernIrisImageFormat> {
        use ModernIrisImageFormat as F;
        match self.format.numeric_code()? {
            0 => Some(F::Pgm),
            1 => Some(F::Ppm),
            2 => Some(F::Png),
            3 => Some(F::Jpeg2000Lossless),
            4 => Some(F::Jpeg2000Lossy),
            _ => None,
        }
    }
    pub fn known_mime(&self) -> Option<&'static str> {
        use ModernIrisImageFormat as F;
        match self.format()? {
            // Netpbm format specifications, Internet Media Type: conventional labels.
            F::Pgm => Some("image/x-portable-graymap"),
            F::Ppm => Some("image/x-portable-pixmap"),
            F::Png => Some("image/png"),
            F::Jpeg2000Lossless | F::Jpeg2000Lossy => Some("image/jp2"),
        }
    }
    pub(super) fn identify(&self) -> Result<(), R> {
        use ModernIrisImageFormat as F;
        if self.bytes.is_empty() {
            return Err(R::ImageEncoding);
        }
        // ISO/IEC 39794-6 7.3.5 selects binary P5/P6 portable maps. This is
        // signature identification, separate from header and pixel validation.
        let valid = match self.format() {
            Some(F::Pgm) => self.bytes.starts_with(b"P5"),
            Some(F::Ppm) => self.bytes.starts_with(b"P6"),
            Some(F::Png) => self
                .bytes
                .starts_with(&[137, b'P', b'N', b'G', 13, 10, 26, 10]),
            Some(F::Jpeg2000Lossless | F::Jpeg2000Lossy) => {
                self.bytes.starts_with(&[0xff, 0x4f, 0xff, 0x51])
                    || self
                        .bytes
                        .starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ', 13, 10, 135, 10])
            }
            None => true,
        };
        if valid { Ok(()) } else { Err(R::ImageEncoding) }
    }
    /// Bounded eight-bit-component JPEG2000 framing/header inspection. It does
    /// not decode pixels or establish cropping, masking, calibration or matching.
    pub fn inspect(&self, policy: ImageInspectionPolicy) -> Result<ImageInspection, R> {
        if !matches!(
            self.format(),
            Some(ModernIrisImageFormat::Jpeg2000Lossless | ModernIrisImageFormat::Jpeg2000Lossy)
        ) || !matches!(self.bit_depth()?, 8 | 24)
        {
            return Err(R::UnsupportedInspection);
        }
        let report = inspect_image(self.bytes, policy)?;
        if report.mime_type() != ImageMimeType::Jpeg2000
            || u32::from(report.components())
                .checked_mul(8)
                .ok_or(R::Arithmetic)?
                != self.bit_depth()?
        {
            return Err(R::ImageHeaderMismatch);
        }
        // The selected VGA image kind carries a fixed raster size; other kinds
        // need pixel/segmentation evidence for their geometric acquisition claims.
        if self.node.code(N::ImageKind).and_then(|v| v.numeric_code()) == Some(2)
            && (report.width() != 640 || report.height() != 480)
        {
            return Err(R::ImageHeaderMismatch);
        }
        Ok(report)
    }
}
impl std::fmt::Debug for ModernIrisImageView<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModernIrisImageView([REDACTED])")
    }
}
