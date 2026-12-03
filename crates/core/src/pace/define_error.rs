// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::PaceKeySpecError;
use crate::security::secure_messaging::SecureMessagingErrorReason;
use rmrtd_crypto::primitives::PrimitiveErrorReason;
use rmrtd_crypto::{CryptoErrorReason, prime_groups::GroupError};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceStage {
    Select,
    Nonce,
    Mapping,
    Agreement,
    Authentication,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PaceTransportErrorReason {
    #[error("card disconnected")]
    Disconnected,
    #[error("operation cancelled")]
    Cancelled,
    #[error("PACE transport failed")]
    Io,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PaceErrorReason {
    #[error("PACE profile is disabled by policy")]
    Policy,
    #[error("unsupported PACE protocol")]
    Protocol,
    #[error("unsupported or inconsistent PACE domain")]
    Domain,
    #[error("invalid PACE password: {0}")]
    Password(PaceKeySpecError),
    #[error("invalid PACE field length")]
    Length,
    #[error("invalid PACE data object")]
    Structure,
    #[error("PACE resource limit exceeded")]
    Size,
    #[error("PACE allocation failed")]
    Allocation,
    #[error("PACE length arithmetic overflow")]
    Arithmetic,
    #[error("PACE random generation failed")]
    Random,
    #[error("PACE reflected public key")]
    Reflection,
    #[error("PACE authentication failed")]
    Authentication,
    #[error("PACE CAM evidence is missing or inconsistent")]
    ChipEvidence,
    #[error("PACE command denied with status {0:#06X}")]
    Denied(u16),
    #[error("PACE transport failed: {0}")]
    Transport(PaceTransportErrorReason),
    #[error("PACE primitive failed: {0}")]
    Primitive(PrimitiveErrorReason),
    #[error("PACE group failed: {0}")]
    Group(CryptoErrorReason),
    #[error("PACE secure channel failed: {0}")]
    SecureMessaging(SecureMessagingErrorReason),
}
impl From<PrimitiveErrorReason> for PaceErrorReason {
    fn from(reason: PrimitiveErrorReason) -> Self {
        Self::Primitive(reason)
    }
}
impl From<GroupError> for PaceErrorReason {
    fn from(error: GroupError) -> Self {
        Self::Group(error.reason())
    }
}
impl From<PaceKeySpecError> for PaceErrorReason {
    fn from(reason: PaceKeySpecError) -> Self {
        Self::Password(reason)
    }
}
impl From<SecureMessagingErrorReason> for PaceErrorReason {
    fn from(reason: SecureMessagingErrorReason) -> Self {
        Self::SecureMessaging(reason)
    }
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("PACE failed during {stage:?}: {reason}")]
pub struct PaceError {
    stage: PaceStage,
    reason: PaceErrorReason,
}
impl PaceError {
    pub fn stage(self) -> PaceStage {
        self.stage
    }
    pub fn reason(self) -> PaceErrorReason {
        self.reason
    }
}
impl PaceStage {
    pub(super) fn failure(self, reason: PaceErrorReason) -> PaceError {
        PaceError {
            stage: self,
            reason,
        }
    }
}
