// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DisplayedImageErrorReason {
    #[error("displayed image count must have one byte")]
    CountLength,
    #[error("displayed image count is outside the supported LDS1 range")]
    CountRange,
    #[error("displayed image count differs from complete input")]
    CountMismatch,
    #[error("displayed image tag differs from its container")]
    ImageTag,
    #[error("reserved displayed image data group")]
    ReservedDataGroup,
    #[error("displayed image data group exceeds local policy")]
    PayloadTooLarge,
    #[error("encoded image exceeds local policy")]
    ImageTooLarge,
    #[error("aggregate image payload exceeds local policy")]
    AggregateTooLarge,
    #[error("unrecognized encoded image format")]
    UnknownFormat,
    #[error("invalid encoded image framing")]
    InvalidImage,
    #[error("unsupported image coding profile")]
    UnsupportedCoding,
    #[error("invalid image dimensions or component metadata")]
    InvalidDimensions,
    #[error("image dimensions exceed caller policy")]
    DimensionLimit,
    #[error("image header metadata disagrees")]
    HeaderMismatch,
    #[error("image inspection policy is invalid")]
    InvalidPolicy,
    #[error("encoded image structure exceeds local policy")]
    StructureLimit,
    #[error("bounded image allocation failed")]
    AllocationFailed,
    #[error("image arithmetic overflow")]
    ArithmeticOverflow,
}
