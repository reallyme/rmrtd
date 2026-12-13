// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::errors::DataGroupValidationError;
pub fn tlv(tag: u32, value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    Ok(encode_lds_envelope(tag, value)?.to_vec())
}
pub fn envelope(
    root: u32,
    declarations: &[u32],
    fields: &[(u32, Vec<u8>)],
) -> Result<Vec<u8>, DataGroupValidationError> {
    let mut list = Vec::new();
    for tag in declarations {
        let bytes = tag.to_be_bytes();
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        list.extend_from_slice(&bytes[start..]);
    }
    let mut body = tlv(0x5c, &list)?;
    for (tag, value) in fields {
        body.extend_from_slice(&tlv(*tag, value)?);
    }
    tlv(root, &body)
}
pub fn one(root: u32, tag: u32, value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    envelope(root, &[tag], &[(tag, value.to_vec())])
}
pub fn names(tag: u32, items: &[&[u8]]) -> Result<Vec<u8>, DataGroupValidationError> {
    let count = u8::try_from(items.len())
        .map_err(|_| rmrtd_core::errors::DetailErrorReason::CountMismatch)?;
    let mut body = tlv(2, &[count])?;
    for item in items {
        body.extend_from_slice(&tlv(tag, item)?);
    }
    Ok(body)
}
pub fn all_personal() -> Result<Vec<(u32, Vec<u8>)>, DataGroupValidationError> {
    Ok(vec![
        (0x5f0e, b"SYNTHETIC<<ALPHA".to_vec()),
        (0xa0, names(0x5f0f, &[b"OTHER<<BETA", b"OTHER<<GAMMA"])?),
        (0x5f10, b"ID123".to_vec()),
        (0x5f2b, b"19900201".to_vec()),
        (0x5f11, b"CITY<REGION".to_vec()),
        (0x5f42, b"ROAD<CITY".to_vec()),
        (0x5f12, b"+123456".to_vec()),
        (0x5f13, b"ENGINEER".to_vec()),
        (0x5f14, b"TITLE".to_vec()),
        (0x5f15, b"SUMMARY".to_vec()),
        (0x5f16, vec![0xff, 0xd8, 0xff, 0xd9]),
        (0x5f17, b"DOC1<DOC2".to_vec()),
        (0x5f18, b"CUSTODY".to_vec()),
    ])
}
pub fn all_document() -> Result<Vec<(u32, Vec<u8>)>, DataGroupValidationError> {
    Ok(vec![
        (0x5f19, b"AUTHORITY".to_vec()),
        (0x5f26, b"20240201".to_vec()),
        (0xa0, names(0x5f1a, &[b"OTHER<<DELTA"])?),
        (0x5f1b, b"OBSERVATION".to_vec()),
        (0x5f1c, b"EXIT".to_vec()),
        (0x5f1d, vec![0xff, 0xd8, 0xff, 0xd9]),
        (0x5f1e, vec![0, 255, 128]),
        (0x5f55, b"20240201235959".to_vec()),
        (0x5f56, b"SER123".to_vec()),
    ])
}
pub fn declared(root: u32, fields: &[(u32, Vec<u8>)]) -> Vec<u32> {
    fields
        .iter()
        .map(|(tag, _)| {
            if *tag == 0xa0 {
                if root == 0x6b { 0x5f0f } else { 0x5f1a }
            } else {
                *tag
            }
        })
        .collect()
}
