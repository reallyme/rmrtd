// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use std::fmt::{Display, Formatter};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SecureMessagingError {
    #[error("secure messaging cipher family is unsupported")]
    UnsupportedCipherFamily,
    #[error("secure messaging key derivation failed for {phase}")]
    KeyDerivationFailed { phase: SecureMessagingKeyPhase },
    #[error(
        "secure messaging plaintext exceeds maximum length: maximum {maximum}, actual {actual}"
    )]
    PlaintextTooLarge { maximum: usize, actual: usize },
    #[error(
        "secure messaging encrypted payload exceeds maximum length: maximum {maximum}, actual {actual}"
    )]
    EncryptedPayloadTooLarge { maximum: usize, actual: usize },
    #[error("secure messaging MAC length mismatch: expected {expected}, actual {actual}")]
    MacLengthMismatch { expected: usize, actual: usize },
    #[error("secure messaging session is in terminal failed state")]
    SessionDefunct,
    #[error("secure messaging terminal security violation")]
    TerminalSecurityViolation,
    #[error("secure messaging sequence counter overflow")]
    SequenceCounterOverflow,
    #[error("secure messaging MAC verification failed")]
    MacVerificationFailed,
    #[error("secure messaging invalid ISO7816-4 padding")]
    InvalidIso7816Padding,
    #[error(
        "secure messaging AES-CMAC key length is invalid: expected one of [16,24,32], actual {actual}"
    )]
    InvalidCmacKeyLength { actual: usize },
    #[error(
        "secure messaging AES-CBC key length is invalid: expected one of [16,24,32], actual {actual}"
    )]
    InvalidAesCbcKeyLength { actual: usize },
    #[error("secure messaging AES input must be block-aligned for {operation}")]
    BlockAlignmentRequired { operation: SecureMessagingOperation },
    #[error("secure messaging cryptographic key rejected by backend")]
    InvalidCipherKey,
}

impl SecureMessagingError {
    #[must_use]
    pub fn stable_code(&self) -> &'static str {
        self.contract_reason().stable_code()
    }

    /// Return the schema-owned boundary reason without exposing error context.
    #[must_use]
    pub fn contract_reason(&self) -> rmrtd_proto::ValidationFailure {
        match self {
            Self::UnsupportedCipherFamily => {
                rmrtd_proto::ValidationFailure::SmUnsupportedCipherFamily
            }
            Self::KeyDerivationFailed { .. } => {
                rmrtd_proto::ValidationFailure::SmKeyDerivationFailed
            }
            Self::PlaintextTooLarge { .. } => rmrtd_proto::ValidationFailure::SmPlaintextTooLarge,
            Self::EncryptedPayloadTooLarge { .. } => {
                rmrtd_proto::ValidationFailure::SmEncryptedTooLarge
            }
            Self::MacLengthMismatch { .. } => rmrtd_proto::ValidationFailure::SmMacLengthMismatch,
            Self::SessionDefunct => rmrtd_proto::ValidationFailure::SmSessionDefunct,
            Self::TerminalSecurityViolation => {
                rmrtd_proto::ValidationFailure::SmTerminalSecurityViolation
            }
            Self::SequenceCounterOverflow => {
                rmrtd_proto::ValidationFailure::SmSequenceCounterOverflow
            }
            Self::MacVerificationFailed => rmrtd_proto::ValidationFailure::SmMacVerificationFailed,
            Self::InvalidIso7816Padding => rmrtd_proto::ValidationFailure::SmInvalidIso7816Padding,
            Self::InvalidCmacKeyLength { .. } => {
                rmrtd_proto::ValidationFailure::SmInvalidCmacKeyLength
            }
            Self::InvalidAesCbcKeyLength { .. } => {
                rmrtd_proto::ValidationFailure::SmInvalidAesCbcKeyLength
            }
            Self::BlockAlignmentRequired { .. } => {
                rmrtd_proto::ValidationFailure::SmBlockAlignmentRequired
            }
            Self::InvalidCipherKey => rmrtd_proto::ValidationFailure::SmInvalidCipherKey,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureMessagingKeyPhase {
    EncryptionKey,
    MacKey,
}

impl Display for SecureMessagingKeyPhase {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EncryptionKey => f.write_str("encryption_key"),
            Self::MacKey => f.write_str("mac_key"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureMessagingOperation {
    Encrypt,
    Decrypt,
}

impl Display for SecureMessagingOperation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encrypt => f.write_str("encrypt"),
            Self::Decrypt => f.write_str("decrypt"),
        }
    }
}
