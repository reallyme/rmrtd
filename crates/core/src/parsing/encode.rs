// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::ber_tlv::MAX_TLV_INPUT_LENGTH;
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;
fn fail(reason: BerTlvErrorReason) -> DataGroupValidationError {
    DataGroupValidationError::BerTlv(reason)
}
/// Callers supply an independently validated identifier; length encoding is shared.
pub(crate) fn encode_frame(
    identifier: &[u8],
    contents: &[u8],
) -> Result<SensitiveBytes, DataGroupValidationError> {
    let size = contents.len().to_be_bytes();
    let start = size
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(size.len());
    let used = &size[start..];
    let length_width = if contents.len() < 128 {
        1
    } else {
        used.len()
            .checked_add(1)
            .ok_or(fail(BerTlvErrorReason::ArithmeticOverflow))?
    };
    let capacity = identifier
        .len()
        .checked_add(length_width)
        .and_then(|n| n.checked_add(contents.len()))
        .ok_or(fail(BerTlvErrorReason::ArithmeticOverflow))?;
    if capacity > MAX_TLV_INPUT_LENGTH {
        return Err(fail(BerTlvErrorReason::InputTooLarge));
    }
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(capacity)
        .map_err(|_| fail(BerTlvErrorReason::AllocationFailed))?;
    output.extend_from_slice(identifier);
    if contents.len() < 128 {
        output.push(
            u8::try_from(contents.len())
                .map_err(|_| fail(BerTlvErrorReason::ArithmeticOverflow))?,
        );
    } else {
        output.push(
            128 | u8::try_from(used.len()).map_err(|_| fail(BerTlvErrorReason::LengthTooLong))?,
        );
        output.extend_from_slice(used);
    }
    output.extend_from_slice(contents);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *output)))
}
