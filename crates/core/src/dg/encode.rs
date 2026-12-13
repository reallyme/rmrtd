// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::{base::DataGroupBuffer, com::ComValidation};
use crate::errors::{BerTlvErrorReason, DataGroupValidationError, LdsErrorReason};
use crate::memory::SensitiveBytes;

/// Encoding is opt-in; a parsed model does not automatically have a record serializer.
pub trait LdsEncode {
    type Error: std::error::Error;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error>;
}
impl LdsEncode for DataGroupBuffer {
    type Error = DataGroupValidationError;
    /// Export the exact validated received envelope, preserving hash input bytes.
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.raw().len())
            .map_err(|_| DataGroupValidationError::BerTlv(BerTlvErrorReason::AllocationFailed))?;
        bytes.extend_from_slice(self.raw());
        Ok(SensitiveBytes::from_vec(bytes))
    }
}
impl LdsEncode for ComValidation {
    type Error = LdsErrorReason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.encode().map(SensitiveBytes::from_vec)
    }
}

/// Construct a definite LDS envelope. ISO 7816 wire identifiers are not DER tag numbers.
pub fn encode_lds_envelope(
    tag: u32,
    contents: &[u8],
) -> Result<SensitiveBytes, DataGroupValidationError> {
    let bytes = tag.to_be_bytes();
    let start =
        bytes
            .iter()
            .position(|byte| *byte != 0)
            .ok_or(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::EndOfContents,
            ))?;
    let identifier = &bytes[start..];
    let (decoded, consumed) = crate::parsing::ber_tlv::decode_tag_prefix(identifier)?;
    if decoded != tag || consumed != identifier.len() {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::NonMinimalTag,
        ));
    }
    crate::parsing::encoding::encode_frame(identifier, contents)
}
