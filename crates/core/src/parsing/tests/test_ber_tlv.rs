// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::checked_offset_add;
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};

#[test]
fn offset_arithmetic_rejects_overflow() {
    assert_eq!(checked_offset_add(usize::MAX, 0), Ok(usize::MAX));
    assert_eq!(
        checked_offset_add(usize::MAX, 1),
        Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::ArithmeticOverflow,
        ))
    );
}
