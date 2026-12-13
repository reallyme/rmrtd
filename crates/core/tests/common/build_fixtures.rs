// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::PassportValidationError;

use rmrtd_core::errors::ErrorReason;

pub(crate) fn err_invalid_input_validation() -> PassportValidationError {
    PassportValidationError::Validation(ErrorReason::InvalidInput)
}
