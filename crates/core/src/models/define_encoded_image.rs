// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{ImageMimeType, ImageType};
use crate::memory::{MAX_FACE_LEN, SensitiveBytes};
use crate::parsing::ber_tlv::MAX_TLV_INPUT_LENGTH;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("image ownership failure: {0}")]
pub struct ImageError(pub ImageErrorReason);
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ImageErrorReason {
    #[error("payload exceeds local image policy")]
    PayloadTooLarge,
    #[error("declared payload length differs from complete input")]
    PayloadLengthMismatch,
    #[error("record length does not cover payload")]
    InvalidRecordLength,
    #[error("invalid declared dimensions")]
    InvalidDimensions,
    #[error("bounded allocation failed")]
    AllocationFailed,
}
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ImageDimensions {
    width: u16,
    height: u16,
}
impl ImageDimensions {
    pub fn new(width: u16, height: u16) -> Result<Self, ImageError> {
        if width == 0 || height == 0 {
            return Err(ImageError(ImageErrorReason::InvalidDimensions));
        }
        Ok(Self { width, height })
    }
    pub fn width(&self) -> u16 {
        self.width
    }
    pub fn height(&self) -> u16 {
        self.height
    }
}
/// Complete encoded bytes with declared metadata. This does not validate image decoding.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncodedImage {
    #[zeroize(skip)]
    kind: ImageType,
    #[zeroize(skip)]
    mime: Option<ImageMimeType>,
    dimensions: Option<ImageDimensions>,
    record_length: usize,
    payload: SensitiveBytes,
}
impl EncodedImage {
    pub fn new(
        kind: ImageType,
        mime: Option<ImageMimeType>,
        dimensions: Option<ImageDimensions>,
        record_length: usize,
        declared_payload_length: usize,
        payload: &[u8],
    ) -> Result<Self, ImageError> {
        if declared_payload_length != payload.len() {
            return Err(ImageError(ImageErrorReason::PayloadLengthMismatch));
        }
        if payload.len() > MAX_FACE_LEN {
            return Err(ImageError(ImageErrorReason::PayloadTooLarge));
        }
        if record_length < payload.len() || record_length > MAX_TLV_INPUT_LENGTH {
            return Err(ImageError(ImageErrorReason::InvalidRecordLength));
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(payload.len())
            .map_err(|_| ImageError(ImageErrorReason::AllocationFailed))?;
        bytes.extend_from_slice(payload);
        Ok(Self {
            kind,
            mime,
            dimensions,
            record_length,
            payload: SensitiveBytes::from_vec(bytes),
        })
    }
    pub fn kind(&self) -> ImageType {
        self.kind
    }
    pub fn mime(&self) -> Option<ImageMimeType> {
        self.mime
    }
    pub fn dimensions(&self) -> Option<&ImageDimensions> {
        self.dimensions.as_ref()
    }
    pub fn record_length(&self) -> usize {
        self.record_length
    }
    pub fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }
    pub fn copy_payload(&self) -> SensitiveBytes {
        self.payload.clone()
    }
}
impl std::fmt::Debug for EncodedImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedImage([REDACTED])")
    }
}
impl std::fmt::Debug for ImageDimensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ImageDimensions([REDACTED])")
    }
}
