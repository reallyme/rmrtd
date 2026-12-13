// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("invalid canonical CBOR: {0}")]
pub struct CborError(pub CborErrorReason);

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CborErrorReason {
    #[error("truncated input")]
    Truncated,
    #[error("container declaration exceeds available input")]
    ContainerLength,
    #[error("unsupported shared codec profile")]
    DependencyProfile,
    #[error("nonminimal argument encoding")]
    NonMinimal,
    #[error("unsupported type")]
    UnsupportedType,
    #[error("integer outside supported signed range")]
    IntegerRange,
    #[error("invalid UTF-8")]
    Utf8,
    #[error("map key must be text")]
    MapKeyType,
    #[error("map keys are duplicated or out of canonical order")]
    MapOrder,
    #[error("trailing data")]
    TrailingData,
    #[error("local size limit exceeded")]
    SizeLimit,
    #[error("local nesting limit exceeded")]
    DepthLimit,
    #[error("local node limit exceeded")]
    NodeLimit,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}
impl From<CborErrorReason> for CborError {
    fn from(value: CborErrorReason) -> Self {
        Self(value)
    }
}
