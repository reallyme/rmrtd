// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DetailErrorReason {
    #[error("unknown detail field")]
    UnknownField,
    #[error("duplicate detail declaration")]
    DuplicateField,
    #[error("detail field count differs from tag list")]
    FieldCount,
    #[error("detail field ordering differs from tag list")]
    FieldOrder,
    #[error("name container used for another field")]
    UnexpectedContainer,
    #[error("repeated name requires its container")]
    NameContainerRequired,
    #[error("name count must have one byte")]
    CountLength,
    #[error("name count differs from container contents")]
    CountMismatch,
    #[error("unexpected name child tag")]
    UnexpectedNameTag,
    #[error("invalid UTF-8 detail text")]
    InvalidUtf8,
    #[error("detail exceeds its byte bound")]
    TextTooLong,
    #[error("invalid detail text")]
    InvalidText,
    #[error("invalid name separators")]
    InvalidName,
    #[error("invalid full date")]
    InvalidDate,
    #[error("invalid personalization timestamp")]
    InvalidTimestamp,
    #[error("missing conditional detail field")]
    MissingConditionalField,
    #[error("detail payload exceeds local policy")]
    PayloadTooLarge,
    #[error("binary detail exceeds local policy")]
    BinaryTooLarge,
    #[error("bounded detail allocation failed")]
    AllocationFailed,
    #[error("detail arithmetic overflow")]
    ArithmeticOverflow,
}
