// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MAX_DISPLAYED_IMAGE_BYTES;
use crate::dg::encoding::{LdsEncode, encode_lds_envelope};
use crate::errors::{DataGroupValidationError, DisplayedImageErrorReason};
use crate::memory::SensitiveBytes;
use crate::models::ImageType;
use crate::models::image_inspection::{ImageInspection, ImageInspectionPolicy, inspect_image};
use crate::parsing::ber_tlv::parse_tlv_exact;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayedImageKind {
    Portrait,
    SignatureOrMark,
}
impl DisplayedImageKind {
    pub fn tag(self) -> u32 {
        match self {
            Self::Portrait => 0x5f40,
            Self::SignatureOrMark => 0x5f43,
        }
    }
    pub fn image_type(self) -> ImageType {
        match self {
            Self::Portrait => ImageType::Portrait,
            Self::SignatureOrMark => ImageType::SignatureOrMark,
        }
    }
    pub fn from_tag(tag: u32) -> Result<Self, DisplayedImageErrorReason> {
        match tag {
            0x5f40 => Ok(Self::Portrait),
            0x5f43 => Ok(Self::SignatureOrMark),
            _ => Err(DisplayedImageErrorReason::ImageTag),
        }
    }
}
/// Unverified encoded image evidence. Inspection is an explicit separate operation.
#[derive(Clone)]
pub struct DisplayedImage {
    kind: DisplayedImageKind,
    bytes: SensitiveBytes,
}
impl DisplayedImage {
    pub fn new(kind: DisplayedImageKind, bytes: &[u8]) -> Result<Self, DisplayedImageErrorReason> {
        if bytes.len() > MAX_DISPLAYED_IMAGE_BYTES {
            return Err(DisplayedImageErrorReason::ImageTooLarge);
        }
        Ok(Self {
            kind,
            bytes: protected_copy(bytes)?,
        })
    }
    pub fn parse(input: &[u8]) -> Result<Self, DataGroupValidationError> {
        let tlv = parse_tlv_exact(input)?;
        Ok(Self::new(
            DisplayedImageKind::from_tag(tlv.tag)?,
            tlv.value,
        )?)
    }
    pub fn kind(&self) -> DisplayedImageKind {
        self.kind
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn inspect(
        &self,
        policy: ImageInspectionPolicy,
    ) -> Result<ImageInspection, DisplayedImageErrorReason> {
        inspect_image(&self.bytes, policy)
    }
    pub fn record_length(&self) -> Result<usize, DataGroupValidationError> {
        let bytes = self.bytes.len().to_be_bytes();
        let nonzero = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        let length_width = if self.bytes.len() < 128 {
            1
        } else {
            bytes
                .len()
                .checked_sub(nonzero)
                .and_then(|n| n.checked_add(1))
                .ok_or(DisplayedImageErrorReason::ArithmeticOverflow)?
        };
        Ok(2_usize
            .checked_add(length_width)
            .and_then(|n| n.checked_add(self.bytes.len()))
            .ok_or(DisplayedImageErrorReason::ArithmeticOverflow)?)
    }
}
pub(super) fn protected_copy(input: &[u8]) -> Result<SensitiveBytes, DisplayedImageErrorReason> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(input.len())
        .map_err(|_| DisplayedImageErrorReason::AllocationFailed)?;
    bytes.extend_from_slice(input);
    Ok(SensitiveBytes::from_vec(bytes))
}
impl LdsEncode for DisplayedImage {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        encode_lds_envelope(self.kind.tag(), &self.bytes)
    }
}
impl zeroize::ZeroizeOnDrop for DisplayedImage {}
impl std::fmt::Debug for DisplayedImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DisplayedImage([REDACTED])")
    }
}
