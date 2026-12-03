// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FACIAL_BLOCK_BYTES, FaceImageHeader, FaceImageHeaderView, IMAGE_INFO_BYTES, LANDMARK_BYTES,
    Landmark, LandmarkView, MAX_FACE_IMAGE_BYTES, MAX_FACE_LANDMARKS, MAX_FACE_RECORD_BYTES,
    cursor::Cursor,
};
use crate::dg::encoding::LdsEncode;
use crate::errors::FaceErrorReason as Reason;
use crate::memory::SensitiveBytes;
use crate::models::image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image};
use crate::models::{FaceImageDataType, ImageMimeType};
use zeroize::Zeroizing;
pub struct FaceImageView<'a> {
    raw: &'a [u8],
    header: FaceImageHeaderView<'a>,
    landmarks: Vec<LandmarkView<'a>>,
    image: &'a [u8],
}
impl<'a> FaceImageView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        let image = Self::read(raw)?;
        image.validate_metadata()?;
        Ok(image)
    }
    /// Read the declared image block while retaining all uninterpreted metadata.
    pub fn read(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_FACE_RECORD_BYTES {
            return Err(Reason::RecordTooLarge);
        }
        let mut cursor = Cursor::new(raw);
        let length = usize::try_from(cursor.u32()?).map_err(|_| Reason::ArithmeticOverflow)?;
        if length != raw.len() {
            return Err(Reason::ImageLength);
        }
        let count = cursor.u16()?;
        if count > MAX_FACE_LANDMARKS {
            return Err(Reason::LandmarkCount);
        }
        let facial = cursor.read(14)?;
        let point_bytes = usize::from(count)
            .checked_mul(LANDMARK_BYTES)
            .ok_or(Reason::ArithmeticOverflow)?;
        let points = cursor.read(point_bytes)?;
        let image_info = cursor.read(IMAGE_INFO_BYTES)?;
        let header = FaceImageHeaderView::read(facial, image_info)?;
        let image = cursor.read(cursor.remaining()?)?;
        if image.len() > MAX_FACE_IMAGE_BYTES {
            return Err(Reason::ImageTooLarge);
        }
        let mut landmarks = Vec::new();
        landmarks
            .try_reserve_exact(usize::from(count))
            .map_err(|_| Reason::AllocationFailed)?;
        for raw_point in points.as_chunks::<LANDMARK_BYTES>().0 {
            let point = LandmarkView::read(raw_point)?;
            landmarks.push(point);
        }
        Ok(Self {
            raw,
            header,
            landmarks,
            image,
        })
    }

    /// Apply semantic metadata checks after structural reading has succeeded.
    pub fn validate_metadata(&self) -> Result<(), Reason> {
        self.header.validate_metadata()?;
        identify(self.image, self.header.encoding()?)?;
        for point in &self.landmarks {
            LandmarkView::parse(point.raw())?
                .check_position(self.header.width(), self.header.height())?;
        }
        Ok(())
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn header(&self) -> &FaceImageHeaderView<'a> {
        &self.header
    }
    pub fn landmarks(&self) -> &[LandmarkView<'a>] {
        &self.landmarks
    }
    pub fn image_bytes(&self) -> &'a [u8] {
        self.image
    }
    pub fn mime_type(&self) -> Result<ImageMimeType, Reason> {
        match self.header.encoding()? {
            FaceImageDataType::Jpeg => Ok(ImageMimeType::Jpeg),
            FaceImageDataType::Jpeg2000 => Ok(ImageMimeType::Jpeg2000),
        }
    }
    pub fn inspect(&self, policy: ImageInspectionPolicy) -> Result<ImageInspection, Reason> {
        let report = inspect_image(self.image, policy).map_err(Reason::Inspection)?;
        let colour = self.header.colour_space_code();
        if report.width() != u32::from(self.header.width())
            || report.height() != u32::from(self.header.height())
            || report.mime_type() != self.mime_type()?
            || matches!(colour, 1 | 2) && report.components() != 3
            || colour == 3 && report.components() != 1
        {
            return Err(Reason::ImageHeaderMismatch);
        }
        Ok(report)
    }
}
fn identify(image: &[u8], encoding: FaceImageDataType) -> Result<(), Reason> {
    if image.len() < super::MIN_FACE_IMAGE_BYTES {
        return Err(Reason::ImageLength);
    }
    // Record parsing identifies the declared encoded evidence. The explicit
    // inspect operation checks framing/headers; neither operation decodes pixels.
    let valid = match encoding {
        FaceImageDataType::Jpeg => image.starts_with(&[0xff, 0xd8, 0xff]),
        FaceImageDataType::Jpeg2000 => {
            image.starts_with(&[0xff, 0x4f, 0xff, 0x51])
                || image.starts_with(&[0, 0, 0, 12, b'j', b'P', b' ', b' ', 13, 10, 135, 10])
        }
    };
    if !valid {
        return Err(Reason::ImageEncoding);
    }
    Ok(())
}
#[derive(Clone)]
pub struct FaceImage {
    raw: SensitiveBytes,
}
impl FaceImage {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        FaceImageView::parse(raw)?;
        Ok(Self { raw: copy(raw)? })
    }
    pub fn new(
        header: &FaceImageHeader,
        landmarks: &[Landmark],
        image: &[u8],
    ) -> Result<Self, Reason> {
        let header = header.view()?;
        if image.len() > MAX_FACE_IMAGE_BYTES {
            return Err(Reason::ImageTooLarge);
        }
        identify(image, header.encoding()?)?;
        let count = u16::try_from(landmarks.len()).map_err(|_| Reason::LandmarkCount)?;
        if count > MAX_FACE_LANDMARKS {
            return Err(Reason::LandmarkCount);
        }
        for point in landmarks {
            point
                .view()?
                .check_position(header.width(), header.height())?;
        }
        let length = FACIAL_BLOCK_BYTES
            .checked_add(IMAGE_INFO_BYTES)
            .and_then(|n| {
                landmarks
                    .len()
                    .checked_mul(LANDMARK_BYTES)
                    .and_then(|p| n.checked_add(p))
            })
            .and_then(|n| n.checked_add(image.len()))
            .ok_or(Reason::ArithmeticOverflow)?;
        let mut raw = allocate(length)?;
        raw.extend_from_slice(
            &u32::try_from(length)
                .map_err(|_| Reason::ArithmeticOverflow)?
                .to_be_bytes(),
        );
        raw.extend_from_slice(&count.to_be_bytes());
        raw.extend_from_slice(header.facial_bytes());
        for point in landmarks {
            raw.extend_from_slice(point.raw());
        }
        raw.extend_from_slice(header.image_info_bytes());
        raw.extend_from_slice(image);
        Ok(Self {
            raw: SensitiveBytes::from_vec(std::mem::take(&mut *raw)),
        })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<FaceImageView<'_>, Reason> {
        FaceImageView::parse(&self.raw)
    }
}
pub(super) fn allocate(size: usize) -> Result<Zeroizing<Vec<u8>>, Reason> {
    if size > MAX_FACE_RECORD_BYTES {
        return Err(Reason::RecordTooLarge);
    }
    // Allocate once before any biometric copy; growing a Vec could free uncleared
    // staging memory even when its final allocation has an erasing owner.
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(size)
        .map_err(|_| Reason::AllocationFailed)?;
    Ok(output)
}
pub(super) fn copy(raw: &[u8]) -> Result<SensitiveBytes, Reason> {
    let mut bytes = allocate(raw.len())?;
    bytes.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
impl LdsEncode for FaceImage {
    type Error = Reason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Reason> {
        copy(&self.raw)
    }
}
impl zeroize::ZeroizeOnDrop for FaceImage {}
impl std::fmt::Debug for FaceImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceImage([REDACTED])")
    }
}
impl std::fmt::Debug for FaceImageView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceImageView([REDACTED])")
    }
}
