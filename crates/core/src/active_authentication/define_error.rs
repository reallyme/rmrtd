// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::PrimitiveErrorReason;
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum AaTransportErrorReason {
    #[error("card disconnected")]
    Disconnected,
    #[error("operation cancelled")]
    Cancelled,
    #[error("AA transport failed")]
    Io,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum AaStoreErrorReason {
    #[error("nonce registry unavailable")]
    Unavailable,
    #[error("nonce registry capacity exhausted")]
    Capacity,
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum AaErrorReason {
    #[error("invalid AA input length")]
    Length,
    #[error("AA local resource bound exceeded")]
    Size,
    #[error("AA allocation failed")]
    Allocation,
    #[error("AA arithmetic overflow")]
    Arithmetic,
    #[error("invalid AA structure")]
    Structure,
    #[error("unsupported AA algorithm")]
    Algorithm,
    #[error("AA profile rejected by policy")]
    Policy,
    #[error("invalid AA public key")]
    Key,
    #[error("AA issuer or data-group authentication failed")]
    Issuer,
    #[error("missing or inconsistent AA SecurityInfo")]
    Metadata,
    #[error("AA signature verification failed")]
    Signature,
    #[error("AA challenge mismatch")]
    Challenge,
    #[error("AA session or document binding mismatch")]
    Binding,
    #[error("AA challenge expired")]
    Expired,
    #[error("invalid AA verification time")]
    Time,
    #[error("AA entropy unavailable or repeated")]
    Random,
    #[error("AA command denied with status {0:#06X}")]
    Denied(u16),
    #[error("AA transport failed: {0}")]
    Transport(AaTransportErrorReason),
    #[error("AA nonce reservation failed: {0}")]
    Store(AaStoreErrorReason),
    #[error("AA primitive failed: {0}")]
    Primitive(PrimitiveErrorReason),
    #[error("AA secure messaging failed: {0}")]
    Messaging(crate::SecureMessagingErrorReason),
}
impl From<PrimitiveErrorReason> for AaErrorReason {
    fn from(reason: PrimitiveErrorReason) -> Self {
        Self::Primitive(reason)
    }
}
impl From<crate::SecureMessagingErrorReason> for AaErrorReason {
    fn from(reason: crate::SecureMessagingErrorReason) -> Self {
        Self::Messaging(reason)
    }
}
