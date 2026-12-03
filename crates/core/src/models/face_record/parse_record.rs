// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FACE_FORMAT_IDENTIFIER, FACE_FORMAT_VERSION, FACIAL_BLOCK_BYTES, FaceImage, FaceImageView,
    FaceRecordLengthStatus, IMAGE_INFO_BYTES, MAX_FACE_IMAGES, MAX_FACE_RECORD_BYTES,
    RECORD_HEADER_BYTES,
    cursor::Cursor,
    image::{allocate, copy},
};
use crate::dg::encoding::LdsEncode;
use crate::errors::FaceErrorReason as Reason;
use crate::memory::SensitiveBytes;
pub struct FaceRecordView<'a> {
    raw: &'a [u8],
    declared_length: u32,
    parsed_length: usize,
    images: Vec<FaceImageView<'a>>,
}
impl<'a> FaceRecordView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        let record = Self::read(raw)?;
        record.validate_declared_length()?;
        // ISO/IEC 19794-5:2005 5.4.3 includes the header and every image
        // block in the record length. The caller's BDB slice must end there.
        if !record.trailing_bytes().is_empty() {
            return Err(Reason::RecordLength);
        }
        record.validate_metadata()?;
        Ok(record)
    }
    /// Read image blocks independently of semantic validity of their metadata.
    pub fn read(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_FACE_RECORD_BYTES {
            return Err(Reason::RecordTooLarge);
        }
        Self::read_blocks(raw)
    }

    fn read_blocks(raw: &'a [u8]) -> Result<Self, Reason> {
        let mut cursor = Cursor::new(raw);
        // ISO/IEC 19794-5:2005 5.4.1 identifies the FAC layout. Check it
        // before treating the following bytes as facial record fields.
        if cursor.read(4)? != FACE_FORMAT_IDENTIFIER {
            return Err(Reason::Identifier);
        }
        if cursor.read(4)? != FACE_FORMAT_VERSION {
            return Err(Reason::Version);
        }
        // ISO/IEC 19794-5:2005 5.4.3 defines the total including its 14-byte
        // header. Retain it as metadata; 5.5.1 bounds each image independently.
        // A redundant total must not truncate a bounded image or hide a suffix.
        let declared_length = cursor.u32()?;
        let count = cursor.u16()?;
        if count == 0 || count > MAX_FACE_IMAGES {
            return Err(Reason::ImageCount);
        }
        let minimum_image_length = FACIAL_BLOCK_BYTES
            .checked_add(IMAGE_INFO_BYTES)
            .ok_or(Reason::ArithmeticOverflow)?;
        let minimum_body_length = usize::from(count)
            .checked_mul(minimum_image_length)
            .ok_or(Reason::ArithmeticOverflow)?;
        let minimum_end = cursor
            .position()
            .checked_add(minimum_body_length)
            .ok_or(Reason::ArithmeticOverflow)?;
        // Each image needs its fixed headers even when its payload is empty.
        // Prove that minimum fits before reserving a count-controlled view list.
        check_record_end(minimum_end, raw.len())?;
        let mut images = Vec::new();
        images
            .try_reserve_exact(usize::from(count))
            .map_err(|_| Reason::AllocationFailed)?;
        for _ in 0..count {
            let start = cursor.position();
            let length_end = start
                .checked_add(super::IMAGE_LENGTH_BYTES)
                .ok_or(Reason::ArithmeticOverflow)?;
            check_record_end(length_end, raw.len())?;
            let block_length =
                usize::try_from(cursor.u32()?).map_err(|_| Reason::ArithmeticOverflow)?;
            let remaining = block_length
                .checked_sub(super::IMAGE_LENGTH_BYTES)
                .ok_or(Reason::ImageLength)?;
            let end = start
                .checked_add(block_length)
                .ok_or(Reason::ArithmeticOverflow)?;
            check_record_end(end, raw.len())?;
            let data = cursor.read(remaining)?;
            // The bounded slice includes its length prefix without staging copies.
            if data.is_empty() {
                return Err(Reason::ImageLength);
            }
            images.push(FaceImageView::read(
                raw.get(start..end).ok_or(Reason::Truncated)?,
            )?);
        }
        Ok(Self {
            raw,
            declared_length,
            parsed_length: cursor.position(),
            images,
        })
    }

    /// Validate facial metadata without changing received bytes.
    pub fn validate_metadata(&self) -> Result<(), Reason> {
        if self.raw.len() < super::MIN_FACE_RECORD_BYTES {
            return Err(Reason::RecordLength);
        }
        for image in &self.images {
            image.validate_metadata()?;
        }
        Ok(())
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn images(&self) -> &[FaceImageView<'a>] {
        &self.images
    }
    /// Unmodified total stored in the received facial-record header.
    pub fn declared_length(&self) -> u32 {
        self.declared_length
    }
    /// Header plus the sum of the parsed image-block lengths, excluding a BDB suffix.
    pub fn parsed_length(&self) -> usize {
        self.parsed_length
    }
    pub fn length_status(&self) -> FaceRecordLengthStatus {
        if usize::try_from(self.declared_length).ok() == Some(self.parsed_length) {
            FaceRecordLengthStatus::Consistent
        } else {
            FaceRecordLengthStatus::Inconsistent
        }
    }
    /// Bounded, borrowed BDB remainder. It is retained and never treated as image data.
    pub fn trailing_bytes(&self) -> &'a [u8] {
        &self.raw[self.parsed_length..]
    }
    /// Strict ISO/IEC 19794-5:2005 5.4.3 conformance, separate from record reading.
    pub fn validate_declared_length(&self) -> Result<(), Reason> {
        match self.length_status() {
            FaceRecordLengthStatus::Consistent => Ok(()),
            FaceRecordLengthStatus::Inconsistent => Err(Reason::RecordLength),
        }
    }
}

fn check_record_end(end: usize, available: usize) -> Result<(), Reason> {
    if end > available {
        return Err(Reason::Truncated);
    }
    if end > MAX_FACE_RECORD_BYTES {
        return Err(Reason::RecordTooLarge);
    }
    Ok(())
}
// Cloning allocates an independent protected owner of the complete FAC record.
#[derive(Clone)]
pub struct FaceRecord {
    raw: SensitiveBytes,
}
impl FaceRecord {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        FaceRecordView::parse(raw)?;
        Ok(Self { raw: copy(raw)? })
    }

    pub fn read(raw: &[u8]) -> Result<Self, Reason> {
        FaceRecordView::read(raw)?;
        Ok(Self { raw: copy(raw)? })
    }
    pub fn new(images: &[FaceImage]) -> Result<Self, Reason> {
        let count = u16::try_from(images.len()).map_err(|_| Reason::ImageCount)?;
        if count == 0 || count > MAX_FACE_IMAGES {
            return Err(Reason::ImageCount);
        }
        let mut size = RECORD_HEADER_BYTES;
        for image in images {
            size = size
                .checked_add(image.raw().len())
                .ok_or(Reason::ArithmeticOverflow)?;
        }
        let mut raw = allocate(size)?;
        raw.extend_from_slice(&FACE_FORMAT_IDENTIFIER);
        raw.extend_from_slice(&FACE_FORMAT_VERSION);
        raw.extend_from_slice(
            &u32::try_from(size)
                .map_err(|_| Reason::ArithmeticOverflow)?
                .to_be_bytes(),
        );
        raw.extend_from_slice(&count.to_be_bytes());
        for image in images {
            raw.extend_from_slice(image.raw());
        }
        Ok(Self {
            raw: SensitiveBytes::from_vec(std::mem::take(&mut *raw)),
        })
    }
    pub fn view(&self) -> Result<FaceRecordView<'_>, Reason> {
        FaceRecordView::read(&self.raw)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn standard_biometric_header() -> &'static [u8] {
        &[0x81, 1, 2, 0x82, 1, 0, 0x87, 2, 1, 1, 0x88, 2, 0, 8]
    }
}
impl LdsEncode for FaceRecord {
    type Error = Reason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Reason> {
        self.view()?;
        copy(&self.raw)
    }
}
impl zeroize::Zeroize for FaceRecord {
    fn zeroize(&mut self) {
        self.raw.clear();
    }
}
impl zeroize::ZeroizeOnDrop for FaceRecord {}
impl std::fmt::Debug for FaceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceRecord([REDACTED])")
    }
}
impl std::fmt::Debug for FaceRecordView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceRecordView([REDACTED])")
    }
}
