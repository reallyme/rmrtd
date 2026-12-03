// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{DetailTag, text};
use crate::errors::{DataGroupValidationError, DetailErrorReason};
use crate::memory::SensitiveText;
use crate::parsing::ber_tlv::parse_tlv_prefix;

pub(super) fn parse(
    value: &[u8],
    tag: DetailTag,
) -> Result<Vec<SensitiveText>, DataGroupValidationError> {
    let (count, mut offset) = parse_tlv_prefix(value)?;
    if count.tag != super::NAME_COUNT_TAG {
        return Err(DetailErrorReason::UnexpectedNameTag.into());
    }
    if count.value.len() != 1 {
        return Err(DetailErrorReason::CountLength.into());
    }
    let count = usize::from(count.value[0]);
    // Part 10 tables 71/73 use a one-byte count and one specified name tag.
    // Check minimum framing before reserving the bounded list, including count 255.
    let minimum = count
        .checked_mul(super::MIN_NAME_FRAME_BYTES)
        .ok_or(DetailErrorReason::ArithmeticOverflow)?;
    if value
        .len()
        .checked_sub(offset)
        .ok_or(DetailErrorReason::ArithmeticOverflow)?
        < minimum
    {
        return Err(DetailErrorReason::CountMismatch.into());
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(count)
        .map_err(|_| DetailErrorReason::AllocationFailed)?;
    for _ in 0..count {
        if offset == value.len() {
            return Err(DetailErrorReason::CountMismatch.into());
        }
        let (child, width) = parse_tlv_prefix(&value[offset..])?;
        if child.tag != tag.wire_tag() {
            return Err(DetailErrorReason::UnexpectedNameTag.into());
        }
        output.push(text::name(child.value)?);
        offset = offset
            .checked_add(width)
            .ok_or(DetailErrorReason::ArithmeticOverflow)?;
    }
    if offset != value.len() {
        return Err(DetailErrorReason::CountMismatch.into());
    }
    Ok(output)
}
