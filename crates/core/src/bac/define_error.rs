// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::ErrorReason;
use rmrtd_crypto::primitives::PrimitiveErrorReason;
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum BacKeyError {
    #[error("invalid BAC document number: {0}")]
    InvalidDocumentNumber(ErrorReason),
    #[error("invalid BAC date of birth: {0}")]
    InvalidDateOfBirth(ErrorReason),
    #[error("invalid BAC date of expiry: {0}")]
    InvalidDateOfExpiry(ErrorReason),
    #[error("BAC key derivation failed: {0}")]
    DerivationFailed(ErrorReason),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacStage {
    Challenge,
    MutualAuthentication,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum BacTransportErrorReason {
    #[error("card disconnected")]
    Disconnected,
    #[error("operation cancelled")]
    Cancelled,
    #[error("card transport failed")]
    Io,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum BacErrorReason {
    #[error("legacy BAC is disabled")]
    Policy,
    #[error("invalid BAC field length")]
    Length,
    #[error("BAC random generation failed")]
    Random,
    #[error("BAC response authentication failed")]
    Authentication,
    #[error("BAC response nonce binding failed")]
    Nonce,
    #[error("BAC transport failed during {stage:?}: {reason}")]
    Transport {
        stage: BacStage,
        reason: BacTransportErrorReason,
    },
    #[error("BAC denied during {stage:?} with status {status_word:#06X}")]
    Denied { stage: BacStage, status_word: u16 },
    #[error("BAC primitive failed: {0}")]
    Primitive(PrimitiveErrorReason),
    #[error("BAC access key failed: {0}")]
    Key(BacKeyError),
}
impl From<PrimitiveErrorReason> for BacErrorReason {
    fn from(reason: PrimitiveErrorReason) -> Self {
        Self::Primitive(reason)
    }
}
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("BAC denied with status word {status_word:#06X}: {reason}")]
pub struct BacDeniedError {
    status_word: u16,
    reason: ErrorReason,
}
impl BacDeniedError {
    pub fn new(status_word: u16, reason: ErrorReason) -> Self {
        Self {
            status_word,
            reason,
        }
    }
    pub fn status_word(&self) -> u16 {
        self.status_word
    }
    pub fn reason(&self) -> ErrorReason {
        self.reason
    }
}
