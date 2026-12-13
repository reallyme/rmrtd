// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum BiometricErrorReason {
    #[error("unsupported biometric data group")]
    DataGroup,
    #[error("unexpected biometric container structure")]
    Structure,
    #[error("invalid instance count width")]
    CountLength,
    #[error("instance count outside profile")]
    CountRange,
    #[error("instance count does not match templates")]
    CountMismatch,
    #[error("invalid biometric header template")]
    HeaderTemplate,
    #[error("unknown biometric header field")]
    UnknownHeaderField,
    #[error("duplicate biometric header field")]
    DuplicateHeaderField,
    #[error("invalid biometric header field length")]
    HeaderLength,
    #[error("missing biometric header field")]
    MissingHeaderField,
    #[error("unsupported patron header version")]
    HeaderVersion,
    #[error("biometric kind does not match its data group")]
    BiometricType,
    #[error("invalid biometric subtype")]
    BiometricSubtype,
    #[error("invalid biometric header date")]
    HeaderDate,
    #[error("unsupported biometric format")]
    UnsupportedFormat,
    #[error("biometric format conflicts with encoding")]
    EncodingMismatch,
    #[error("unknown biometric data block tag")]
    DataBlockTag,
    #[error("invalid constructed biometric data wrapper")]
    DataBlockWrapper,
    #[error("protected biometric template requires authentication")]
    ProtectedTemplate,
    #[error("malformed protected biometric template")]
    ProtectedStructure,
    #[error("issuer data outside allowed empty group position")]
    DiscretionaryPlacement,
    #[error("biometric container exceeds byte budget")]
    ContainerTooLarge,
    #[error("biometric data block exceeds byte budget")]
    DataBlockTooLarge,
    #[error("aggregate biometric payload exceeds byte budget")]
    AggregateTooLarge,
    #[error("issuer data exceeds byte budget")]
    DiscretionaryTooLarge,
    #[error("biometric decoder did not consume its complete block")]
    DecoderConsumption,
    #[error("biometric decoder rejected its block")]
    DecoderRejected,
    #[error("allocation failed")]
    AllocationFailed,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}
