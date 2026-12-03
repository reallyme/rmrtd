// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "image_inspection/read_cursor.rs"]
mod cursor;
#[path = "image_inspection/inspect_jp2.rs"]
mod jp2;
#[path = "image_inspection/inspect_jpeg.rs"]
mod jpeg;
#[path = "image_inspection/inspect_jpeg2000.rs"]
mod jpeg2000;
use crate::errors::DisplayedImageErrorReason;
use crate::models::ImageMimeType;
use zeroize::{Zeroize, ZeroizeOnDrop};
const MAX_ENCODED_BYTES: usize = 1024 * 1024;
const MAX_STRUCTURE_ITEMS: usize = 4096;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageInspectionDepth {
    FramingAndHeader,
}
/// Caller policy, not holder data. No decoded pixel buffers are allocated here.
#[derive(Debug, Clone, Copy)]
pub struct ImageInspectionPolicy {
    max_width: u32,
    max_height: u32,
    max_pixels: u64,
}
impl ImageInspectionPolicy {
    pub fn new(
        max_width: u32,
        max_height: u32,
        max_pixels: u64,
    ) -> Result<Self, DisplayedImageErrorReason> {
        if max_width == 0 || max_height == 0 || max_pixels == 0 || max_pixels > 64 * 1024 * 1024 {
            return Err(DisplayedImageErrorReason::InvalidPolicy);
        }
        Ok(Self {
            max_width,
            max_height,
            max_pixels,
        })
    }
    fn check(self, header: &Header) -> Result<(), DisplayedImageErrorReason> {
        if header.width == 0 || header.height == 0 || !matches!(header.components, 1 | 3) {
            return Err(DisplayedImageErrorReason::InvalidDimensions);
        }
        let pixels = u64::from(header.width)
            .checked_mul(u64::from(header.height))
            .ok_or(DisplayedImageErrorReason::ArithmeticOverflow)?;
        if header.width > self.max_width
            || header.height > self.max_height
            || pixels > self.max_pixels
        {
            return Err(DisplayedImageErrorReason::DimensionLimit);
        }
        Ok(())
    }
}
impl Default for ImageInspectionPolicy {
    fn default() -> Self {
        Self {
            max_width: 8192,
            max_height: 8192,
            max_pixels: 16 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Header {
    width: u32,
    height: u32,
    components: u8,
}
/// Validated framing/header metadata only; entropy and pixels remain unverified.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ImageInspection {
    header: Header,
    #[zeroize(skip)]
    mime: ImageMimeType,
}
impl ImageInspection {
    pub fn width(&self) -> u32 {
        self.header.width
    }
    pub fn height(&self) -> u32 {
        self.header.height
    }
    pub fn components(&self) -> u8 {
        self.header.components
    }
    pub fn mime_type(&self) -> ImageMimeType {
        self.mime
    }
    pub fn depth(&self) -> ImageInspectionDepth {
        ImageInspectionDepth::FramingAndHeader
    }
}
impl std::fmt::Debug for ImageInspection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ImageInspection([REDACTED])")
    }
}
pub fn inspect_image(
    input: &[u8],
    policy: ImageInspectionPolicy,
) -> Result<ImageInspection, DisplayedImageErrorReason> {
    if input.len() > MAX_ENCODED_BYTES {
        return Err(DisplayedImageErrorReason::ImageTooLarge);
    }
    let (header, mime) = if input.starts_with(&[0xff, 0xd8]) {
        (jpeg::inspect(input)?, ImageMimeType::Jpeg)
    } else if input.starts_with(&[0xff, 0x4f]) {
        (jpeg2000::inspect(input)?, ImageMimeType::Jpeg2000)
    } else if input.starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ']) {
        (jp2::inspect(input)?, ImageMimeType::Jpeg2000)
    } else {
        return Err(DisplayedImageErrorReason::UnknownFormat);
    };
    policy.check(&header)?;
    Ok(ImageInspection { header, mime })
}
