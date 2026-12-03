// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ErrorReason {
    #[error("parse failed")]
    ParseFailed,
    #[error("encode failed")]
    EncodeFailed,
    #[error("decode failed")]
    DecodeFailed,
    #[error("external dependency failure")]
    ExternalDependencyFailure,
    #[error("invalid input")]
    InvalidInput,
    #[error("invalid length")]
    InvalidLength,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
    #[error("BER-TLV identifier exceeds supported representation")]
    BerTlvTagTooLong,
    #[error("structural violation")]
    StructuralViolation,
    #[error("missing required data")]
    MissingData,
    #[error("unsupported operation")]
    UnsupportedOperation,
    #[error("cryptographic operation failed")]
    CryptoOperationFailed,
    #[error("cryptographic failure code: {0}")]
    CryptoFailure(u64),
    #[error("integrity hash mismatch")]
    IntegrityHashMismatch,
    #[error("PACE MAC verification failed")]
    PaceMacFailure,
    #[error("certificate expired")]
    CertificateExpired,
    #[error("certificate invalid")]
    CertificateInvalid,
    #[error("integrity verification failed")]
    IntegrityVerificationFailed,
    #[error("policy violation")]
    PolicyViolation,
    #[error("state violation")]
    StateViolation,
    #[error("size violation")]
    SizeViolation,
    #[error("internal invariant violated")]
    InternalInvariantViolation,
}

impl ErrorReason {
    #[must_use]
    pub fn is_terminal_security_violation(self) -> bool {
        matches!(
            self,
            Self::IntegrityHashMismatch | Self::IntegrityVerificationFailed | Self::PaceMacFailure
        )
    }
}
