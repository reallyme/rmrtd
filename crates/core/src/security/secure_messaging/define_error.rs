// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::PrimitiveErrorReason;
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SecureMessagingErrorReason {
    #[error("secure messaging suite is disabled by policy")]
    Policy,
    #[error("invalid secure messaging key")]
    Key,
    #[error("secure messaging restart requires fresh keys")]
    KeyReuse,
    #[error("invalid secure messaging counter width")]
    CounterLength,
    #[error("secure messaging counter exhausted")]
    CounterOverflow,
    #[error("secure messaging session is defunct")]
    SessionDefunct,
    #[error("secure messaging command/response sequence violated")]
    Sequence,
    #[error("invalid command APDU")]
    Command,
    #[error("unsupported command class")]
    CommandClass,
    #[error("invalid expected response length")]
    ExpectedLength,
    #[error("secure messaging resource limit exceeded")]
    Size,
    #[error("secure messaging buffer allocation failed")]
    Allocation,
    #[error("secure messaging length arithmetic overflow")]
    Arithmetic,
    #[error("secure messaging response authentication failed")]
    ResponseAuthentication,
    #[error("secure messaging primitive failed: {0}")]
    Primitive(PrimitiveErrorReason),
}
impl From<PrimitiveErrorReason> for SecureMessagingErrorReason {
    fn from(reason: PrimitiveErrorReason) -> Self {
        Self::Primitive(reason)
    }
}
