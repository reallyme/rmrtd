// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::biometric::{BiometricFormat, BiometricKind};
use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::errors::DataGroupValidationError;
pub fn tlv(tag: u32, value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    encode_lds_envelope(tag, value).map(|v| v.to_vec())
}
pub fn header(format: BiometricFormat) -> Result<Vec<u8>, DataGroupValidationError> {
    let (owner, kind) = format.identifiers();
    let mut bytes = tlv(
        0x81,
        &[u8::try_from(format.kind().biometric_type())
            .map_err(|_| rmrtd_core::errors::BiometricErrorReason::ArithmeticOverflow)?],
    )?;
    if format.kind() != BiometricKind::Face {
        bytes.extend_from_slice(&tlv(0x82, &[0])?);
    }
    bytes.extend_from_slice(&tlv(0x87, &owner.to_be_bytes())?);
    bytes.extend_from_slice(&tlv(0x88, &kind.to_be_bytes())?);
    Ok(bytes)
}
pub fn template(header: &[u8], tag: u32, data: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    tlv(0x7f60, &[tlv(0xa1, header)?, tlv(tag, data)?].concat())
}
pub fn group(count: &[u8], templates: &[Vec<u8>]) -> Result<Vec<u8>, DataGroupValidationError> {
    tlv(0x7f61, &[tlv(2, count)?, templates.concat()].concat())
}
