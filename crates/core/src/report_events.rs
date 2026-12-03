// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError};
use buffa::Enumeration;
use rmrtd_proto::{Audit, AuditRecord, ValidationFailure};
use std::fmt::{Display, Formatter};

const CORRELATION_ID_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEvent {
    SessionStarted,
    SessionCompleted,
    ValidationStarted,
    ValidationCompleted,
    ChallengeIssued,
    ChallengeVerified,
    TerminalSecurityViolation,
}

impl AuditEvent {
    #[must_use]
    pub fn code(self) -> &'static str {
        Audit::from(self).proto_name()
    }
}

impl From<AuditEvent> for Audit {
    fn from(event: AuditEvent) -> Self {
        match event {
            AuditEvent::SessionStarted => Self::SessionStarted,
            AuditEvent::SessionCompleted => Self::SessionCompleted,
            AuditEvent::ValidationStarted => Self::ValidationStarted,
            AuditEvent::ValidationCompleted => Self::ValidationCompleted,
            AuditEvent::ChallengeIssued => Self::ChallengeIssued,
            AuditEvent::ChallengeVerified => Self::ChallengeVerified,
            AuditEvent::TerminalSecurityViolation => Self::TerminalSecurityViolation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCorrelationId([u8; 16]);

impl SessionCorrelationId {
    pub fn generate() -> Result<Self, PassportValidationError> {
        let mut bytes = [0_u8; 16];
        rmrtd_crypto::random::fill_random(
            &mut bytes,
            rmrtd_crypto::random::RngOutputKind::Generic,
        )?;
        if bytes == [0_u8; 16] {
            return Err(PassportValidationError::Validation(
                ErrorReason::ExternalDependencyFailure,
            ));
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl Display for SessionCorrelationId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for value in self.0 {
            write!(f, "{value:02x}")?;
        }
        Ok(())
    }
}

/// Build the authoritative event before a logger or persistence adapter projects it.
/// The correlation identifier is independent of passport identity and evidence.
/// # Errors
/// Returns a fixed resource failure if the protected record cannot be allocated.
pub fn create_audit_record(
    event: AuditEvent,
    session_id: SessionCorrelationId,
    error: Option<&PassportValidationError>,
) -> Result<AuditRecord, PassportValidationError> {
    let mut identifier = Vec::new();
    identifier
        .try_reserve_exact(CORRELATION_ID_BYTES)
        .map_err(|_| PassportValidationError::Validation(ErrorReason::SizeViolation))?;
    identifier.extend_from_slice(&session_id.as_bytes());
    Ok(AuditRecord {
        event: Audit::from(event).into(),
        session_id: identifier.into(),
        terminal: error.is_some_and(PassportValidationError::is_terminal_security_violation),
        failure: error
            .map(PassportValidationError::contract_reason)
            .unwrap_or(ValidationFailure::Unspecified)
            .into(),
    })
}

/// Emit the diagnostic projection of a schema-owned successful security event.
/// The calling application controls filtering and output through its subscriber.
///
/// ```
/// use rmrtd_core::{AuditEvent, PassportValidationError, SessionCorrelationId, audit_event};
/// # fn main() -> Result<(), PassportValidationError> {
/// let session = SessionCorrelationId::generate()?;
/// audit_event(AuditEvent::ValidationStarted, session)?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns a fixed resource failure if the event cannot be created.
pub fn audit_event(
    event: AuditEvent,
    session_id: SessionCorrelationId,
) -> Result<(), PassportValidationError> {
    let record = create_audit_record(event, session_id, None)?;
    tracing::info!(
        target: "audit",
        event_code = event.code(),
        session_id = %session_id,
        terminal = record.terminal,
        "security_event"
    );
    Ok(())
}

/// Emit the diagnostic projection of a schema-owned failed security event.
/// # Errors
/// Returns a fixed resource failure if the event cannot be created.
pub fn audit_failure(
    event: AuditEvent,
    session_id: SessionCorrelationId,
    error: &PassportValidationError,
) -> Result<(), PassportValidationError> {
    let record = create_audit_record(event, session_id, Some(error))?;
    tracing::error!(
        target: "audit",
        event_code = event.code(),
        session_id = %session_id,
        error_code = error.contract_reason().stable_code(),
        terminal = record.terminal,
        "security_failure"
    );
    Ok(())
}
