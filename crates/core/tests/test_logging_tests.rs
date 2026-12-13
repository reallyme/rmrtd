// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use buffa::Message;
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::{
    AuditEvent, PassportValidationError, SessionCorrelationId, audit_event, audit_failure,
    create_audit_record,
};
use rmrtd_proto::{Audit, AuditRecord, ValidationFailure};
use std::sync::Mutex;

#[test]
fn session_correlation_id_is_fixed_size_hex() {
    let id = SessionCorrelationId::generate();
    assert!(id.is_ok());
    let id = id.unwrap_or_else(|_| SessionCorrelationId::from_bytes([0xAA_u8; 16]));
    let rendered = id.to_string();
    assert_eq!(rendered.len(), 32);
    assert!(rendered.chars().all(|ch| ch.is_ascii_hexdigit()));
}

#[test]
fn audit_logging_uses_the_callers_subscriber() -> Result<(), PassportValidationError> {
    let io_error = |_| PassportValidationError::Validation(ErrorReason::ExternalDependencyFailure);
    let capture = tempfile::NamedTempFile::new().map_err(io_error)?;
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(Mutex::new(capture.reopen().map_err(io_error)?))
        .finish();
    tracing::subscriber::with_default(subscriber, audit_helpers_accept_typed_errors)?;

    let output = std::fs::read_to_string(capture.path()).map_err(io_error)?;
    assert!(output.contains(AuditEvent::ValidationStarted.code()));
    assert!(output.contains(AuditEvent::TerminalSecurityViolation.code()));
    assert!(output.contains("terminal=true"));
    Ok(())
}

#[test]
fn audit_helpers_accept_typed_errors() -> Result<(), PassportValidationError> {
    let session = SessionCorrelationId::from_bytes([0x11_u8; 16]);
    audit_event(AuditEvent::ValidationStarted, session)?;
    let err = PassportValidationError::Validation(ErrorReason::IntegrityHashMismatch);
    audit_failure(AuditEvent::TerminalSecurityViolation, session, &err)?;
    Ok(())
}

#[test]
fn audit_record_round_trips_schema_owned_event_and_failure() -> Result<(), PassportValidationError>
{
    let identifier = [0x11; 16];
    let session = SessionCorrelationId::from_bytes(identifier);
    let failure = PassportValidationError::ClaimsDigestMismatch;
    let record = create_audit_record(AuditEvent::ValidationCompleted, session, Some(&failure))?;
    let bytes = record
        .try_encode_to_vec()
        .map_err(|_| PassportValidationError::Validation(ErrorReason::EncodeFailed))?;
    let decoded = AuditRecord::decode_from_slice(&bytes)
        .map_err(|_| PassportValidationError::Validation(ErrorReason::DecodeFailed))?;
    assert_eq!(decoded.event.as_known(), Some(Audit::ValidationCompleted));
    assert_eq!(decoded.session_id.as_slice(), identifier);
    assert_eq!(
        decoded.failure.as_known(),
        Some(ValidationFailure::ReqClaimsDigestMismatch)
    );
    assert!(decoded.terminal);

    let success = create_audit_record(AuditEvent::ValidationStarted, session, None)?;
    assert_eq!(
        success.failure.as_known(),
        Some(ValidationFailure::Unspecified)
    );
    assert!(!success.terminal);
    Ok(())
}
