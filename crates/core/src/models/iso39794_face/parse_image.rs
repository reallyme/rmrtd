// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FaceBlockKind as K, FaceFieldName as N, FaceNode, FaceValue, MAX_MODERN_FACE_REPRESENTATIONS,
};
use crate::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
use crate::models::{
    ImageMimeType,
    image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image},
};
/// Encoding identifiers are public format classifications, not holder data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModernFaceImageFormat {
    Unknown,
    Other,
    Jpeg,
    Jpeg2000Lossy,
    Jpeg2000Lossless,
    Png,
    Pgm,
    Ppm,
}
pub struct ModernFaceImageView<'v, 'a> {
    node: &'v FaceNode<'a>,
    info: &'v FaceNode<'a>,
    bytes: &'a [u8],
}
impl<'v, 'a> ModernFaceImageView<'v, 'a> {
    pub(super) fn from_node(node: &'v FaceNode<'a>) -> Result<Self, R> {
        if node.kind() != K::Image2D {
            return Err(R::UnsupportedRepresentation);
        }
        Ok(Self {
            node,
            info: node.child(N::Information2D).ok_or(C::MissingField)?,
            bytes: node.octets(N::ImageBytes).ok_or(C::MissingField)?,
        })
    }
    pub fn node(&self) -> &'v FaceNode<'a> {
        self.node
    }
    pub fn information(&self) -> &'v FaceNode<'a> {
        self.info
    }
    pub fn image_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn format(&self) -> Option<ModernFaceImageFormat> {
        use ModernFaceImageFormat as F;
        match self.info.enumeration(N::ImageFormat)?.numeric_code()? {
            0 => Some(F::Unknown),
            1 => Some(F::Other),
            2 => Some(F::Jpeg),
            3 => Some(F::Jpeg2000Lossy),
            4 => Some(F::Jpeg2000Lossless),
            5 => Some(F::Png),
            6 => Some(F::Pgm),
            7 => Some(F::Ppm),
            _ => None,
        }
    }
    pub fn known_mime(&self) -> Option<ImageMimeType> {
        match self.format()? {
            ModernFaceImageFormat::Jpeg => Some(ImageMimeType::Jpeg),
            ModernFaceImageFormat::Jpeg2000Lossy | ModernFaceImageFormat::Jpeg2000Lossless => {
                Some(ImageMimeType::Jpeg2000)
            }
            _ => None,
        }
    }
    pub fn dimensions(&self) -> Result<Option<(u16, u16)>, R> {
        let Some(size) = self.info.child(N::ImageSize) else {
            return Ok(None);
        };
        let w = size.unsigned(N::Width).ok_or(C::MissingField)?.to_u64()?;
        let h = size.unsigned(N::Height).ok_or(C::MissingField)?.to_u64()?;
        Ok(Some((
            u16::try_from(w).map_err(|_| R::Range)?,
            u16::try_from(h).map_err(|_| R::Range)?,
        )))
    }
    /// Explicit bounded framing/header inspection; it never decodes pixels or
    /// verifies capture quality, physical measurements, liveness or matching.
    pub fn inspect(&self, policy: ImageInspectionPolicy) -> Result<ImageInspection, R> {
        let mime = self.known_mime().ok_or(R::UnsupportedImageFormat)?;
        let report = inspect_image(self.bytes, policy)?;
        if report.mime_type() != mime {
            return Err(R::ImageHeaderMismatch);
        }
        if let Some((w, h)) = self.dimensions()?
            && ((w != 0 && u32::from(w) != report.width())
                || (h != 0 && u32::from(h) != report.height()))
        {
            return Err(R::ImageHeaderMismatch);
        }
        if let Some(code) = self
            .info
            .enumeration(N::ColourSpace)
            .and_then(|c| c.numeric_code())
        {
            if matches!(code, 3 | 6) {
                return Err(R::UnsupportedImageFormat);
            }
            if matches!(code, 2 | 4) && report.components() != 3
                || code == 5 && report.components() != 1
            {
                return Err(R::ImageHeaderMismatch);
            }
        }
        Ok(report)
    }
    pub(super) fn identify(&self) -> Result<(), R> {
        use ModernFaceImageFormat as F;
        if self.bytes.len() < crate::models::face_record::MIN_FACE_IMAGE_BYTES {
            return Err(R::ImageEncoding);
        }
        // Record validation identifies the declared evidence; inspect performs
        // the separate bounded framing/header capability used by other modalities.
        let valid = match self.format() {
            Some(F::Jpeg) => self.bytes.starts_with(&[0xff, 0xd8, 0xff]),
            Some(F::Jpeg2000Lossy | F::Jpeg2000Lossless) => {
                self.bytes.starts_with(&[0xff, 0x4f, 0xff, 0x51])
                    || self
                        .bytes
                        .starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ', 13, 10, 135, 10])
            }
            Some(F::Png) => self
                .bytes
                .starts_with(&[137, b'P', b'N', b'G', 13, 10, 26, 10]),
            Some(F::Pgm) => self.bytes.starts_with(b"P5") || self.bytes.starts_with(b"P2"),
            Some(F::Ppm) => self.bytes.starts_with(b"P6") || self.bytes.starts_with(b"P3"),
            _ => true,
        };
        if !valid {
            return Err(R::ImageEncoding);
        }
        Ok(())
    }
}
pub(super) fn collect<'v, 'a>(
    node: &'v FaceNode<'a>,
    out: &mut Vec<ModernFaceImageView<'v, 'a>>,
) -> Result<(), R> {
    if node.kind() == K::Image2D {
        if out.len() >= MAX_MODERN_FACE_REPRESENTATIONS {
            return Err(R::ImageLimit);
        }
        out.try_reserve(1).map_err(|_| R::Allocation)?;
        out.push(ModernFaceImageView::from_node(node)?);
        return Ok(());
    }
    for field in node.fields() {
        if let FaceValue::Child(values) | FaceValue::List(values) = field.value() {
            for value in values {
                collect(value, out)?;
            }
        }
    }
    Ok(())
}
impl std::fmt::Debug for ModernFaceImageView<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModernFaceImageView([REDACTED])")
    }
}
