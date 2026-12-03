// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::security::secure_messaging::SecureMessagingErrorReason;
use rmrtd_crypto::primitives::PrimitiveErrorReason;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TaTransportErrorReason {
    #[error("transport unavailable")]
    Unavailable,
    #[error("transport delivery failed")]
    Delivery,
    #[error("transport cancelled")]
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TaSignerErrorReason {
    #[error("signing key unavailable")]
    Unavailable,
    #[error("signing operation denied")]
    Denied,
    #[error("signing operation failed")]
    Failed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TaClockErrorReason {
    #[error("trusted clock unavailable")]
    Unavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TaErrorReason {
    #[error("invalid certificate structure")]
    Structure,
    #[error("unsupported certificate profile")]
    Profile,
    #[error("invalid public-key reference")]
    Reference,
    #[error("invalid certificate date")]
    Date,
    #[error("invalid certificate authorization")]
    Authorization,
    #[error("unsupported algorithm")]
    Algorithm,
    #[error("disabled by cryptographic policy")]
    Policy,
    #[error("unsupported capability")]
    Unsupported,
    #[error("invalid or unavailable domain parameters")]
    Domain,
    #[error("invalid public key")]
    PublicKey,
    #[error("signature verification failed")]
    Signature,
    #[error("invalid certificate chain")]
    Chain,
    #[error("invalid role transition")]
    Role,
    #[error("certificate outside validity interval")]
    Validity,
    #[error("duplicate public-key reference")]
    Duplicate,
    #[error("local size limit exceeded")]
    Size,
    #[error("invalid length")]
    Length,
    #[error("checked arithmetic failed")]
    Arithmetic,
    #[error("allocation failed")]
    Allocation,
    #[error("protocol context does not match")]
    Binding,
    #[error("card rejected operation with status {0:04x}")]
    Denied(u16),
    #[error("transport failed: {0}")]
    Transport(TaTransportErrorReason),
    #[error("signer failed: {0}")]
    Signer(TaSignerErrorReason),
    #[error("clock failed: {0}")]
    Clock(TaClockErrorReason),
    #[error("cryptographic primitive failed: {0}")]
    Primitive(#[from] PrimitiveErrorReason),
    #[error("secure messaging failed: {0}")]
    SecureMessaging(#[from] SecureMessagingErrorReason),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaStage {
    Prepare,
    SelectIssuer,
    Certificate,
    SelectTerminal,
    Challenge,
    Sign,
    Authenticate,
}
impl TaStage {
    pub(super) fn failure(self, reason: TaErrorReason) -> TaError {
        TaError {
            stage: self,
            reason,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("terminal authentication failed at {stage:?}: {reason}")]
pub struct TaError {
    pub stage: TaStage,
    pub reason: TaErrorReason,
}
