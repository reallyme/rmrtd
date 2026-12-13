// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

/// Fixed, payload-free reasons shared by the LDS cursor and structural validators.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum BerTlvErrorReason {
    #[error("identifier exceeds supported wire representation")]
    TagTooLong,
    #[error("identifier is truncated")]
    TruncatedTag,
    #[error("identifier encoding is not minimal")]
    NonMinimalTag,
    #[error("length octet is missing")]
    MissingLength,
    #[error("length field is truncated")]
    TruncatedLength,
    #[error("length field exceeds supported width")]
    LengthTooLong,
    #[error("indefinite length is unsupported")]
    IndefiniteLength,
    #[error("length encoding is not minimal")]
    NonMinimalLength,
    #[error("declared value is truncated")]
    TruncatedValue,
    #[error("trailing data after encoded object")]
    TrailingData,
    #[error("input exceeds the configured byte limit")]
    InputTooLarge,
    #[error("container exceeds the child limit")]
    TooManyChildren,
    #[error("tree exceeds the node limit")]
    TooManyNodes,
    #[error("nesting limit is invalid")]
    InvalidDepthLimit,
    #[error("child limit is invalid")]
    InvalidChildLimit,
    #[error("nesting exceeds the configured limit")]
    DepthExceeded,
    #[error("length or offset arithmetic overflow")]
    ArithmeticOverflow,
    #[error("bounded allocation failed")]
    AllocationFailed,
    #[error("primitive type uses constructed encoding")]
    ConstructedPrimitive,
    #[error("constructed type uses primitive encoding")]
    PrimitiveContainer,
    #[error("end-of-contents is invalid in definite encoding")]
    EndOfContents,
    #[error("BOOLEAN is not canonical")]
    InvalidBoolean,
    #[error("INTEGER is not canonical")]
    InvalidInteger,
    #[error("BIT STRING is not canonical")]
    InvalidBitString,
    #[error("NULL is not canonical")]
    InvalidNull,
    #[error("OBJECT IDENTIFIER is not canonical")]
    InvalidObjectIdentifier,
    #[error("expected tag set is empty")]
    EmptyExpectedTags,
}
