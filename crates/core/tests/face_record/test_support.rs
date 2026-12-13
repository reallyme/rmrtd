// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::FaceErrorReason as Reason;
pub const JPEG: &[u8] = include_bytes!("../../../../vectors/positive/displayed_gray.jpg");
pub const JP2: &[u8] = include_bytes!("../../../../vectors/positive/displayed_gray.jp2");
pub const J2K: &[u8] = include_bytes!("../../../../vectors/positive/displayed_gray.j2k");
pub fn header(encoding: u8) -> [u8; 26] {
    let mut bytes = [0; 26];
    bytes[15] = encoding;
    bytes[17] = 2;
    bytes[19] = 2;
    bytes[20] = 3;
    bytes
}
pub fn image(attributes: &[u8; 26], points: &[[u8; 8]], payload: &[u8]) -> Result<Vec<u8>, Reason> {
    let length = 32_usize
        .checked_add(
            points
                .len()
                .checked_mul(8)
                .ok_or(Reason::ArithmeticOverflow)?,
        )
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(Reason::ArithmeticOverflow)?;
    let mut out = Vec::new();
    out.extend_from_slice(
        &u32::try_from(length)
            .map_err(|_| Reason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    out.extend_from_slice(
        &u16::try_from(points.len())
            .map_err(|_| Reason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    out.extend_from_slice(&attributes[..14]);
    for point in points {
        out.extend_from_slice(point);
    }
    out.extend_from_slice(&attributes[14..]);
    out.extend_from_slice(payload);
    Ok(out)
}
pub fn record(images: &[Vec<u8>]) -> Result<Vec<u8>, Reason> {
    let mut length = 14_usize;
    for image in images {
        length = length
            .checked_add(image.len())
            .ok_or(Reason::ArithmeticOverflow)?;
    }
    let mut out = b"FAC\0".to_vec();
    out.extend_from_slice(b"010\0");
    out.extend_from_slice(
        &u32::try_from(length)
            .map_err(|_| Reason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    out.extend_from_slice(
        &u16::try_from(images.len())
            .map_err(|_| Reason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    for image in images {
        out.extend_from_slice(image);
    }
    Ok(out)
}
