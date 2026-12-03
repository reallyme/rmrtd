// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    COUNT_TAG, DisplayedImage, DisplayedImageKind, MAX_AGGREGATE_IMAGE_BYTES,
    MAX_DISPLAYED_GROUP_BYTES, MAX_IMAGE_COUNT, MIN_IMAGE_COUNT, image::protected_copy,
};
use crate::dg::encoding::{LdsEncode, encode_lds_envelope};
use crate::errors::{DataGroupId, DataGroupValidationError, DisplayedImageErrorReason};
use crate::memory::SensitiveBytes;
use crate::parsing::ber_tlv::{parse_tlv_exact, parse_tlv_prefix};
use zeroize::Zeroizing;
#[derive(Clone)]
pub struct DisplayedImages {
    group: DataGroupId,
    images: Vec<DisplayedImage>,
    received: SensitiveBytes,
    payload_length: usize,
}
fn group_kind(group: DataGroupId) -> Result<DisplayedImageKind, DisplayedImageErrorReason> {
    match group {
        DataGroupId::Dg5 => Ok(DisplayedImageKind::Portrait),
        DataGroupId::Dg7 => Ok(DisplayedImageKind::SignatureOrMark),
        DataGroupId::Dg6 => Err(DisplayedImageErrorReason::ReservedDataGroup),
        _ => Err(DisplayedImageErrorReason::ImageTag),
    }
}
impl DisplayedImages {
    pub fn parse(input: &[u8], group: DataGroupId) -> Result<Self, DataGroupValidationError> {
        let kind = group_kind(group)?;
        if input.len() > MAX_DISPLAYED_GROUP_BYTES {
            return Err(DisplayedImageErrorReason::PayloadTooLarge.into());
        }
        let root = parse_tlv_exact(input)?;
        if root.tag != u32::from(group.tag()) {
            return Err(DataGroupValidationError::UnexpectedTag {
                expected: u32::from(group.tag()),
                actual: root.tag,
            });
        }
        if root.value.is_empty() {
            return Err(DataGroupValidationError::MissingRequiredChildTag(COUNT_TAG));
        }
        let (count, count_width) = parse_tlv_prefix(root.value)?;
        if count.tag != COUNT_TAG {
            return Err(DataGroupValidationError::UnexpectedTag {
                expected: COUNT_TAG,
                actual: count.tag,
            });
        }
        if count.value.len() != 1 {
            return Err(DisplayedImageErrorReason::CountLength.into());
        }
        let count = count.value[0];
        check_count(usize::from(count))?;
        let mut children = Vec::new();
        children
            .try_reserve_exact(usize::from(count))
            .map_err(|_| DisplayedImageErrorReason::AllocationFailed)?;
        let mut remainder = &root.value[count_width..];
        while !remainder.is_empty() {
            if children.len() == usize::from(count) {
                return Err(DisplayedImageErrorReason::CountMismatch.into());
            }
            let (child, width) = parse_tlv_prefix(remainder)?;
            children.push(child);
            remainder = &remainder[width..];
        }
        if children.len() != usize::from(count) {
            return Err(DisplayedImageErrorReason::CountMismatch.into());
        }
        let mut total = 0_usize;
        // Doc 9303 Part 10 tables 58/62 bind the image tag to its DG; tables
        // 60/64 restrict the instance count. Check all budgets before PII copies.
        for child in &children {
            if child.tag != kind.tag() {
                return Err(DisplayedImageErrorReason::ImageTag.into());
            }
            if child.value.len() > super::MAX_DISPLAYED_IMAGE_BYTES {
                return Err(DisplayedImageErrorReason::ImageTooLarge.into());
            }
            total = total
                .checked_add(child.value.len())
                .ok_or(DisplayedImageErrorReason::ArithmeticOverflow)?;
        }
        if total > MAX_AGGREGATE_IMAGE_BYTES {
            return Err(DisplayedImageErrorReason::AggregateTooLarge.into());
        }
        let mut images = Vec::new();
        images
            .try_reserve_exact(usize::from(count))
            .map_err(|_| DisplayedImageErrorReason::AllocationFailed)?;
        for child in &children {
            images.push(DisplayedImage::new(kind, child.value)?);
        }
        Ok(Self {
            group,
            images,
            received: protected_copy(input)?,
            payload_length: root.value.len(),
        })
    }
    pub fn new(
        group: DataGroupId,
        images: Vec<DisplayedImage>,
    ) -> Result<Self, DataGroupValidationError> {
        let kind = group_kind(group)?;
        check_count(images.len())?;
        let count =
            u8::try_from(images.len()).map_err(|_| DisplayedImageErrorReason::CountRange)?;
        let count_record = encode_lds_envelope(COUNT_TAG, &[count])?;
        let mut body_length = count_record.len();
        let mut total = 0_usize;
        for image in &images {
            if image.kind() != kind {
                return Err(DisplayedImageErrorReason::ImageTag.into());
            }
            total = total
                .checked_add(image.bytes().len())
                .ok_or(DisplayedImageErrorReason::ArithmeticOverflow)?;
            body_length = body_length
                .checked_add(image.record_length()?)
                .ok_or(DisplayedImageErrorReason::ArithmeticOverflow)?;
        }
        if total > MAX_AGGREGATE_IMAGE_BYTES {
            return Err(DisplayedImageErrorReason::AggregateTooLarge.into());
        }
        if body_length > MAX_DISPLAYED_GROUP_BYTES {
            return Err(DisplayedImageErrorReason::PayloadTooLarge.into());
        }
        // Reserve before copying PII: Vec growth could free an uncleared allocation.
        let mut body = Zeroizing::new(Vec::new());
        body.try_reserve_exact(body_length)
            .map_err(|_| DisplayedImageErrorReason::AllocationFailed)?;
        body.extend_from_slice(&count_record);
        for image in &images {
            body.extend_from_slice(&image.encode_lds()?);
        }
        let received = encode_lds_envelope(u32::from(group.tag()), &body)?;
        if received.len() > MAX_DISPLAYED_GROUP_BYTES {
            return Err(DisplayedImageErrorReason::PayloadTooLarge.into());
        }
        Ok(Self {
            group,
            images,
            received,
            payload_length: body.len(),
        })
    }
    pub fn group(&self) -> DataGroupId {
        self.group
    }
    pub fn images(&self) -> &[DisplayedImage] {
        &self.images
    }
    pub fn image_count(&self) -> usize {
        self.images.len()
    }
    pub fn payload_length(&self) -> usize {
        self.payload_length
    }
    pub fn raw(&self) -> &[u8] {
        &self.received
    }
}
fn check_count(count: usize) -> Result<(), DisplayedImageErrorReason> {
    if !(usize::from(MIN_IMAGE_COUNT)..=usize::from(MAX_IMAGE_COUNT)).contains(&count) {
        return Err(DisplayedImageErrorReason::CountRange);
    }
    Ok(())
}
impl LdsEncode for DisplayedImages {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        Ok(protected_copy(&self.received)?)
    }
}
impl zeroize::ZeroizeOnDrop for DisplayedImages {}
impl std::fmt::Debug for DisplayedImages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DisplayedImages([REDACTED])")
    }
}
