// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ModernFaceErrorReason {
    #[error("invalid modern face schema: {0}")]
    Common(#[from] crate::common_biometric_error::CommonBiometricErrorReason),
    #[error("invalid DER boolean")]
    Boolean,
    #[error("modern face value outside its range")]
    Range,
    #[error("modern face integer exceeds local precision budget")]
    IntegerLimit,
    #[error("unrecognized modern face enumeration code")]
    EnumCode,
    #[error("modern face data conflicts with the selected profile")]
    Profile,
    #[error("unsupported face representation")]
    UnsupportedRepresentation,
    #[error("image encoding is unavailable for this representation")]
    UnsupportedImageFormat,
    #[error("image evidence conflicts with its declared encoding")]
    ImageEncoding,
    #[error("invalid representation count")]
    RepresentationCount,
    #[error("duplicate representation identifier")]
    DuplicateRepresentation,
    #[error("texture coordinate exceeds a known image dimension")]
    CoordinateBounds,
    #[error("image dimension policy exceeded")]
    DimensionLimit,
    #[error("image header differs from declared metadata")]
    ImageHeaderMismatch,
    #[error("image inspection failed: {0}")]
    Inspection(#[from] crate::displayed_image_error::DisplayedImageErrorReason),
    #[error("modern face byte budget exceeded")]
    TooLarge,
    #[error("modern face node budget exceeded")]
    NodeLimit,
    #[error("modern face image budget exceeded")]
    ImageLimit,
    #[error("bounded modern face allocation failed")]
    Allocation,
    #[error("modern face arithmetic overflow")]
    Arithmetic,
}
