// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum IrisErrorReason {
    #[error("truncated iris record")]
    Truncated,
    #[error("invalid IIR identifier")]
    Identifier,
    #[error("unsupported iris record version")]
    Version,
    #[error("iris record length mismatch")]
    RecordLength,
    #[error("invalid iris header length")]
    HeaderLength,
    #[error("invalid iris image properties")]
    Properties,
    #[error("reserved iris property bits are set")]
    Reserved,
    #[error("unsupported iris image format")]
    Format,
    #[error("invalid iris intensity depth")]
    Depth,
    #[error("raw iris dimensions are unavailable")]
    Dimensions,
    #[error("iris dimensions exceed policy")]
    DimensionLimit,
    #[error("invalid capture device identifier")]
    DeviceIdentifier,
    #[error("invalid iris eye count")]
    EyeCount,
    #[error("invalid iris eye designation")]
    Eye,
    #[error("invalid iris image count")]
    ImageCount,
    #[error("iris image count exceeds policy")]
    ImageLimit,
    #[error("invalid iris image sequence")]
    Sequence,
    #[error("invalid iris quality code")]
    Quality,
    #[error("inconsistent iris rotation metadata")]
    Rotation,
    #[error("iris image length mismatch")]
    ImageLength,
    #[error("image encoding conflicts with iris metadata")]
    ImageEncoding,
    #[error("iris byte budget exceeded")]
    TooLarge,
    #[error("iris arithmetic overflow")]
    Arithmetic,
    #[error("allocation failed")]
    Allocation,
    #[error("DG4 requires one eye per template")]
    Dg4Feature,
    #[error("eye identity conflicts with biometric header")]
    Subtype,
    #[error("native inspection unavailable for this iris encoding")]
    UnsupportedInspection,
    #[error("image header conflicts with iris metadata")]
    ImageHeaderMismatch,
    #[error("image inspection failed: {0}")]
    Inspection(crate::displayed_image_error::DisplayedImageErrorReason),
}
