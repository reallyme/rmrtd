// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::positions::Positions;
use super::{MrzDocumentType, check_digit, trim_trailing_fillers};
use crate::errors::{DataGroupValidationError, MrzErrorReason};
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;

// TD1 (Doc 9303 Part 5, 4.2.2) has nine principal and fifteen optional
// positions. TD2's optional field is shorter.
const MAX_NUMBER_AND_OPTIONAL_BYTES: usize = 24;

pub(super) struct NumberParts {
    pub number: SensitiveBytes,
    pub optional1: SensitiveBytes,
    pub optional2: SensitiveBytes,
    pub digit: u8,
}
pub(super) fn read(
    layout: MrzDocumentType,
    raw: &[u8],
    p: &Positions,
) -> Result<NumberParts, DataGroupValidationError> {
    let principal = &raw[p.number.clone()];
    let mut number = Zeroizing::new(Vec::with_capacity(MAX_NUMBER_AND_OPTIONAL_BYTES));
    let optional = &raw[p.optional1.clone()];
    let mut optional1 = trim_trailing_fillers(optional);
    let digit = if raw[p.number_digit] == b'<'
        && matches!(layout, MrzDocumentType::Td1 | MrzDocumentType::Td2)
    {
        // Doc 9303 Parts 5/6, 4.2.2 and note j: the nine principal positions
        // contain number data, including fillers representing spaces. With
        // a continuation, even a filler at the ninth position is internal.
        let boundary = continuation_boundary(principal, optional)?;
        let digit_index = boundary
            .checked_sub(1)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        let digit = optional[digit_index];
        number.extend_from_slice(principal);
        number.extend_from_slice(&optional[..digit_index]);
        let remainder = boundary
            .checked_add(1)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        optional1 = trim_trailing_fillers(&optional[remainder..]);
        digit
    } else {
        number.extend_from_slice(trim_trailing_fillers(principal));
        raw[p.number_digit]
    };
    if !number.iter().any(u8::is_ascii_alphanumeric) {
        return Err(MrzErrorReason::InvalidDocumentNumber.into());
    }
    let number = SensitiveBytes::from_vec(std::mem::take(&mut *number));
    Ok(NumberParts {
        number,
        optional1: SensitiveBytes::from_vec(optional1.to_vec()),
        optional2: SensitiveBytes::from_vec(
            trim_trailing_fillers(&raw[p.optional2.clone()]).to_vec(),
        ),
        digit,
    })
}

fn continuation_boundary(
    principal: &[u8],
    optional: &[u8],
) -> Result<usize, DataGroupValidationError> {
    let first_filler = optional.iter().position(|byte| *byte == b'<');
    if let Some(separator) = first_filler.filter(|&index| index >= 2) {
        let digit = separator
            .checked_sub(1)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        // A syntactically complete ordinary split is authoritative. An invalid
        // digit there cannot be bypassed by a coincidental digit in optional data.
        if optional[digit].is_ascii_digit() {
            return Ok(separator);
        }
    }

    let mut covered = Zeroizing::new([0; MAX_NUMBER_AND_OPTIONAL_BYTES]);
    let width = principal
        .len()
        .checked_add(optional.len())
        .ok_or(MrzErrorReason::ArithmeticOverflow)?;
    let covered_optional = covered
        .get_mut(principal.len()..width)
        .ok_or(MrzErrorReason::ArithmeticOverflow)?;
    covered_optional.copy_from_slice(optional);
    covered[..principal.len()].copy_from_slice(principal);

    let mut matched = None;
    for (boundary, pair) in optional.windows(2).enumerate().skip(1) {
        if !pair[0].is_ascii_digit() || pair[1] != b'<' {
            continue;
        }
        let end = principal
            .len()
            .checked_add(boundary)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        if check_digit(&covered[..end], false)? != pair[0] {
            continue;
        }
        let separator = boundary
            .checked_add(1)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        // The same filler can encode a space. Require a unique verified split
        // when the first filler could not end a complete continuation.
        if matched.replace(separator).is_some() {
            return Err(MrzErrorReason::InvalidDocumentNumber.into());
        }
    }

    // A malformed candidate in an ordinary digit position still reports the
    // conventional document-number check-digit error.
    matched
        .or(first_filler.filter(|&index| index >= 2))
        .ok_or_else(|| MrzErrorReason::InvalidDocumentNumber.into())
}

pub(super) fn verify_number(parts: &NumberParts) -> bool {
    check_digit(&parts.number, false).is_ok_and(|digit| digit == parts.digit)
}
