// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    BiometricTemplateView, HeaderTag, MAX_BIOMETRIC_CONTAINER_BYTES, StandardBiometricHeaderView,
};
use crate::dg::encoding::encode_lds_envelope;
use crate::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;
pub(super) fn wrapper_length(length: usize) -> Result<usize, Reason> {
    let width = if length < 128 {
        1
    } else {
        length
            .to_be_bytes()
            .iter()
            .skip_while(|b| **b == 0)
            .count()
            .checked_add(1)
            .ok_or(Reason::ArithmeticOverflow)?
    };
    length
        .checked_add(width)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reason::ArithmeticOverflow)
}
pub(super) fn copy(value: &[u8]) -> Result<SensitiveBytes, DataGroupValidationError> {
    if value.len() > MAX_BIOMETRIC_CONTAINER_BYTES {
        return Err(Reason::ContainerTooLarge.into());
    }
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(value.len())
        .map_err(|_| Reason::AllocationFailed)?;
    output.extend_from_slice(value);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *output)))
}
pub(super) fn join(parts: &[&[u8]]) -> Result<SensitiveBytes, DataGroupValidationError> {
    let mut size = 0_usize;
    for part in parts {
        size = size
            .checked_add(part.len())
            .ok_or(Reason::ArithmeticOverflow)?;
    }
    if size > MAX_BIOMETRIC_CONTAINER_BYTES {
        return Err(Reason::ContainerTooLarge.into());
    }
    // Reserve exactly once before staging PII; buffer growth must not free a
    // previous sensitive allocation without clearing it.
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(size)
        .map_err(|_| Reason::AllocationFailed)?;
    for part in parts {
        output.extend_from_slice(part);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *output)))
}
pub(super) fn header(
    value: &StandardBiometricHeaderView<'_>,
) -> Result<SensitiveBytes, DataGroupValidationError> {
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(HeaderTag::ALL.len())
        .map_err(|_| Reason::AllocationFailed)?;
    for tag in HeaderTag::ALL {
        if let Some(bytes) = value.get(tag) {
            encoded.push(encode_lds_envelope(tag.tag(), bytes)?);
        }
    }
    let mut parts = Vec::new();
    parts
        .try_reserve_exact(encoded.len())
        .map_err(|_| Reason::AllocationFailed)?;
    for value in &encoded {
        parts.push(value.as_slice());
    }
    join(&parts)
}
pub(super) fn normalized(
    record: &BiometricTemplateView<'_>,
) -> Result<SensitiveBytes, DataGroupValidationError> {
    let header = header(record.header())?;
    let header = encode_lds_envelope(super::HEADER_TAG, &header)?;
    let block = encode_lds_envelope(record.encoding().tag(), record.wire_data())?;
    encode_lds_envelope(super::TEMPLATE_TAG, &join(&[&header, &block])?)
}
