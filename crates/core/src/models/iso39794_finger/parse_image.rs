// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FingerBlockKind as K, FingerCodeView, FingerFieldName as N, FingerNode};
use crate::errors::{CommonBiometricErrorReason as C, ModernFingerErrorReason as R};
use crate::models::{
    ImageMimeType,
    image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModernFingerImageFormat {
    Pgm,
    Wsq,
    Jpeg2000Lossy,
    Jpeg2000Lossless,
    Png,
}
pub struct ModernFingerImageView<'v, 'a> {
    node: &'v FingerNode<'a>,
    position: &'v FingerCodeView<'a>,
    format: &'v FingerCodeView<'a>,
    bytes: &'a [u8],
}
impl<'v, 'a> ModernFingerImageView<'v, 'a> {
    pub(super) fn from_node(node: &'v FingerNode<'a>) -> Result<Self, R> {
        if node.kind() != K::Representation {
            return Err(C::Tag.into());
        }
        Ok(Self {
            node,
            position: node.code(N::Position).ok_or(C::MissingField)?,
            format: node.code(N::ImageFormat).ok_or(C::MissingField)?,
            bytes: node.octets(N::ImageBytes).ok_or(C::MissingField)?,
        })
    }
    pub fn node(&self) -> &'v FingerNode<'a> {
        self.node
    }
    pub fn position(&self) -> &'v FingerCodeView<'a> {
        self.position
    }
    pub fn image_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn format_code(&self) -> &'v FingerCodeView<'a> {
        self.format
    }
    pub fn format(&self) -> Option<ModernFingerImageFormat> {
        use ModernFingerImageFormat as F;
        match self.format.numeric_code()? {
            0 => Some(F::Pgm),
            1 => Some(F::Wsq),
            2 => Some(F::Jpeg2000Lossy),
            3 => Some(F::Jpeg2000Lossless),
            4 => Some(F::Png),
            _ => None,
        }
    }
    pub fn known_mime(&self) -> Option<&'static str> {
        use ModernFingerImageFormat as F;
        match self.format()? {
            // Netpbm PGM specification, Internet Media Type: conventional label.
            F::Pgm => Some("image/x-portable-graymap"),
            F::Wsq => Some("image/x-wsq"),
            F::Jpeg2000Lossy | F::Jpeg2000Lossless => Some("image/jp2"),
            F::Png => Some("image/png"),
        }
    }
    pub(super) fn identify(&self) -> Result<(), R> {
        use ModernFingerImageFormat as F;
        if self.bytes.is_empty() {
            return Err(R::ImageEncoding);
        }
        // Identification consumes no pixel decoder and makes no acquisition,
        // losslessness, quality or matching claim. Unknown formats remain opaque.
        let valid = match self.format() {
            Some(F::Pgm) => self.bytes.starts_with(b"P2") || self.bytes.starts_with(b"P5"),
            Some(F::Wsq) => self.bytes.starts_with(&[0xff, 0xa0]),
            Some(F::Jpeg2000Lossy | F::Jpeg2000Lossless) => {
                self.bytes.starts_with(&[0xff, 0x4f, 0xff, 0x51])
                    || self
                        .bytes
                        .starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ', 13, 10, 135, 10])
            }
            Some(F::Png) => self
                .bytes
                .starts_with(&[137, b'P', b'N', b'G', 13, 10, 26, 10]),
            None => true,
        };
        if valid { Ok(()) } else { Err(R::ImageEncoding) }
    }
    /// Explicit bounded eight-bit grayscale JPEG2000 framing/header inspection.
    /// Pixel decoding and validating received capture/processing claims are separate.
    pub fn inspect(&self, policy: ImageInspectionPolicy) -> Result<ImageInspection, R> {
        if !matches!(
            self.format(),
            Some(
                ModernFingerImageFormat::Jpeg2000Lossy | ModernFingerImageFormat::Jpeg2000Lossless
            )
        ) {
            return Err(R::UnsupportedInspection);
        }
        let report = inspect_image(self.bytes, policy)?;
        if report.mime_type() != ImageMimeType::Jpeg2000 || report.components() != 1 {
            return Err(R::ImageHeaderMismatch);
        }
        // Local consistency policy uses actual inspected dimensions, never
        // dimensions invented from absent metadata or a runtime image descriptor.
        if let Some(segmentations) = self.node.children(N::Segmentations) {
            for segmentation in segmentations {
                for segment in segmentation.children(N::Segments).ok_or(C::MissingField)? {
                    for coordinate in segment.children(N::Coordinates).ok_or(C::MissingField)? {
                        let x = coordinate.unsigned(N::X).ok_or(C::MissingField)?;
                        let y = coordinate.unsigned(N::Y).ok_or(C::MissingField)?;
                        if x >= report.width() || y >= report.height() {
                            return Err(R::CoordinateBounds);
                        }
                    }
                }
            }
        }
        Ok(report)
    }
}
impl std::fmt::Debug for ModernFingerImageView<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModernFingerImageView([REDACTED])")
    }
}
