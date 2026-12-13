// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::errors::DataGroupValidationError;
pub const JPEG: &[u8] = include_bytes!("../../../../vectors/positive/displayed_gray.jpg");
pub const JP2: &[u8] = include_bytes!("../../../../vectors/positive/displayed_gray.jp2");
pub const J2K: &[u8] = include_bytes!("../../../../vectors/positive/displayed_gray.j2k");
pub fn tlv(tag: u32, value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    Ok(encode_lds_envelope(tag, value)?.to_vec())
}
pub fn group(
    root: u32,
    tag: u32,
    count: &[u8],
    images: &[&[u8]],
) -> Result<Vec<u8>, DataGroupValidationError> {
    let mut body = tlv(2, count)?;
    for image in images {
        body.extend_from_slice(&tlv(tag, image)?);
    }
    tlv(root, &body)
}
pub fn marker_segment(image: &[u8], marker: u16) -> Option<usize> {
    let bytes = marker.to_be_bytes();
    image.windows(2).position(|pair| pair == bytes)
}
pub fn jp2_box(kind: &[u8; 4], value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    let length = value
        .len()
        .checked_add(8)
        .ok_or(rmrtd_core::errors::DisplayedImageErrorReason::ArithmeticOverflow)?;
    let mut output = u32::try_from(length)
        .map_err(|_| rmrtd_core::errors::DisplayedImageErrorReason::ArithmeticOverflow)?
        .to_be_bytes()
        .to_vec();
    output.extend_from_slice(kind);
    output.extend_from_slice(value);
    Ok(output)
}
