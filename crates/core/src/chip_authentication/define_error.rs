// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::security::secure_messaging::SecureMessagingErrorReason;
use rmrtd_crypto::primitives::PrimitiveErrorReason;
use rmrtd_crypto::{CryptoErrorReason, prime_groups::GroupError};
use thiserror::Error;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaStage {
    Prepare,
    Select,
    Agreement,
    Confirmation,
    Server,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CaTransportErrorReason {
    #[error("card disconnected")]
    Disconnected,
    #[error("operation cancelled")]
    Cancelled,
    #[error("CA transport failed")]
    Io,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CaStoreErrorReason {
    #[error("CA reservation unavailable")]
    Unavailable,
    #[error("CA reservation capacity exceeded")]
    Capacity,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CaErrorReason {
    #[error("CA profile disabled by policy")]
    Policy,
    #[error("CA algorithm unsupported")]
    Algorithm,
    #[error("CA version unsupported")]
    Version,
    #[error("CA metadata missing or inconsistent")]
    Metadata,
    #[error("CA key selection ambiguous")]
    Ambiguous,
    #[error("CA domain unsupported or inconsistent")]
    Domain,
    #[error("CA public key invalid")]
    Key,
    #[error("CA issuer authentication failed")]
    Issuer,
    #[error("CA field length invalid")]
    Length,
    #[error("CA structure invalid")]
    Structure,
    #[error("CA resource limit exceeded")]
    Size,
    #[error("CA allocation failed")]
    Allocation,
    #[error("CA length arithmetic overflow")]
    Arithmetic,
    #[error("CA entropy unavailable or exhausted")]
    Random,
    #[error("CA reflected public key")]
    Reflection,
    #[error("CA confirmation failed")]
    Confirmation,
    #[error("CA session or document mismatch")]
    Binding,
    #[error("CA time invalid")]
    Time,
    #[error("CA challenge expired")]
    Expired,
    #[error("CA command denied: {0:#06X}")]
    Denied(u16),
    #[error("CA transport failed: {0}")]
    Transport(CaTransportErrorReason),
    #[error("CA reservation failed: {0}")]
    Store(CaStoreErrorReason),
    #[error("CA primitive failed: {0}")]
    Primitive(PrimitiveErrorReason),
    #[error("CA group failed: {0}")]
    Group(CryptoErrorReason),
    #[error("CA secure messaging failed: {0}")]
    SecureMessaging(SecureMessagingErrorReason),
}
impl From<PrimitiveErrorReason> for CaErrorReason {
    fn from(e: PrimitiveErrorReason) -> Self {
        Self::Primitive(e)
    }
}
impl From<GroupError> for CaErrorReason {
    fn from(e: GroupError) -> Self {
        Self::Group(e.reason())
    }
}
impl From<SecureMessagingErrorReason> for CaErrorReason {
    fn from(e: SecureMessagingErrorReason) -> Self {
        Self::SecureMessaging(e)
    }
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("CA failed during {stage:?}: {reason}")]
pub struct CaError {
    stage: CaStage,
    reason: CaErrorReason,
}
impl CaError {
    pub fn stage(self) -> CaStage {
        self.stage
    }
    pub fn reason(self) -> CaErrorReason {
        self.reason
    }
}
impl CaStage {
    pub(super) fn failure(self, reason: CaErrorReason) -> CaError {
        CaError {
            stage: self,
            reason,
        }
    }
}
