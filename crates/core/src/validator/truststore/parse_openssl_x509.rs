// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError, UnixTimeSeconds};
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::error::ErrorStack;

pub(crate) fn openssl_reason(error: &ErrorStack) -> ErrorReason {
    error
        .errors()
        .first()
        .map(|entry| ErrorReason::CryptoFailure(entry.code()))
        .unwrap_or(ErrorReason::CryptoOperationFailed)
}

pub(crate) fn x509_error(
    context: crate::errors::ValidationContext,
    reason: ErrorReason,
) -> PassportValidationError {
    PassportValidationError::X509ProcessingContext { context, reason }
}

pub(crate) fn unix_time_seconds_from_openssl_time(
    time: &Asn1TimeRef,
    context: crate::errors::ValidationContext,
) -> Result<UnixTimeSeconds, PassportValidationError> {
    let epoch =
        Asn1Time::from_unix(0).map_err(|error| x509_error(context, openssl_reason(&error)))?;
    let delta = epoch
        .as_ref()
        .diff(time)
        .map_err(|error| x509_error(context, openssl_reason(&error)))?;
    let days = i64::from(delta.days);
    let seconds = i64::from(delta.secs);
    let day_seconds = days
        .checked_mul(86_400)
        .ok_or(x509_error(context, ErrorReason::InternalInvariantViolation))?;
    let unix_seconds = day_seconds
        .checked_add(seconds)
        .ok_or(x509_error(context, ErrorReason::InternalInvariantViolation))?;
    Ok(UnixTimeSeconds::new(unix_seconds))
}
