// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{PassportValidationError, ValidationContext};
use rmrtd_proto::{IssuanceRequest, PassportEvidence};

pub(crate) fn require_evidence(
    request: &IssuanceRequest,
) -> Result<&PassportEvidence, PassportValidationError> {
    request
        .evidence
        .as_option()
        .ok_or(PassportValidationError::MissingField(
            ValidationContext::NfcEvidence,
        ))
}
