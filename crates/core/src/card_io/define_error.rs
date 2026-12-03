// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::transport::{CardInterruption, CardTransportErrorReason};
use crate::security::secure_messaging::SecureMessagingErrorReason;
use thiserror::Error;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EvidenceSourceErrorReason {
    #[error("source unavailable")]
    Unavailable,
    #[error("source read failed")]
    Read,
    #[error("source cancelled")]
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CardErrorReason {
    #[error("invalid local resource limits")]
    Limits,
    #[error("range outside the bounded artifact")]
    Bounds,
    #[error("checked arithmetic failed")]
    Arithmetic,
    #[error("allocation failed")]
    Allocation,
    #[error("unsupported capability")]
    Unsupported,
    #[error("invalid operation in this session state")]
    State,
    #[error("connection or evidence owner closed")]
    Closed,
    #[error("malformed response or file framing")]
    Structure,
    #[error("conflicting evidence bytes")]
    CacheConflict,
    #[error("requested evidence is not buffered")]
    CacheMiss,
    #[error("source ended before its declared length")]
    Truncated,
    #[error("source made no progress")]
    NoProgress,
    #[error("exchange or read budget exhausted")]
    Budget,
    #[error("invalid or expired cursor mark")]
    Mark,
    #[error("evidence store is already borrowed")]
    Borrowed,
    #[error("card rejected operation with status {0:04x}")]
    Denied(u16),
    #[error("card file not found")]
    FileNotFound,
    #[error("card access denied")]
    AccessDenied,
    #[error("transport failed: {0}")]
    Transport(#[from] CardTransportErrorReason),
    #[error("operation interrupted: {0}")]
    Interrupted(#[from] CardInterruption),
    #[error("evidence source failed: {0}")]
    Source(#[from] EvidenceSourceErrorReason),
    #[error("active authentication failed: {0}")]
    ActiveAuthentication(crate::active_authentication::AaErrorReason),
    #[error("secure messaging failed: {0}")]
    SecureMessaging(#[from] SecureMessagingErrorReason),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardStage {
    Open,
    Select,
    Read,
    Exchange,
    Protocol,
    Close,
}
impl CardStage {
    pub(crate) fn failure(self, reason: CardErrorReason) -> CardError {
        CardError {
            stage: self,
            reason,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("card operation failed at {stage:?}: {reason}")]
pub struct CardError {
    pub stage: CardStage,
    pub reason: CardErrorReason,
}
/// Public ISO status metadata; it never contains an APDU or identity bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardStatus(u16);
impl CardStatus {
    pub fn new(word: u16) -> Self {
        Self(word)
    }
    pub fn word(self) -> u16 {
        self.0
    }
    pub fn is_success(self) -> bool {
        self.0 == 0x9000
    }
    pub fn is_eof(self) -> bool {
        self.0 == 0x6282
    }
    pub fn check_file(self) -> Result<(), CardErrorReason> {
        match self.0 {
            0x9000 | 0x6282 => Ok(()),
            0x6a82 => Err(CardErrorReason::FileNotFound),
            0x6982 | 0x6985 | 0x6986 => Err(CardErrorReason::AccessDenied),
            word => Err(CardErrorReason::Denied(word)),
        }
    }
    pub(crate) fn corrected_length(self) -> Option<u32> {
        self.length_for(0x6c)
    }
    pub(crate) fn remaining(self) -> Option<u32> {
        self.length_for(0x61)
    }
    fn length_for(self, first: u8) -> Option<u32> {
        let [high, low] = self.0.to_be_bytes();
        (high == first).then_some(if low == 0 { 256 } else { u32::from(low) })
    }
}
