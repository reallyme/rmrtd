// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ModernFingerErrorReason {
    #[error("invalid modern fingerprint schema: {0}")]
    Common(#[from] crate::common_biometric_error::CommonBiometricErrorReason),
    #[error("invalid DER boolean")]
    Boolean,
    #[error("unrecognized modern fingerprint code")]
    EnumCode,
    #[error("modern fingerprint value outside its range")]
    Range,
    #[error("invalid coordinate count")]
    CoordinateCount,
    #[error("invalid representation count")]
    RepresentationCount,
    #[error("invalid VisibleString comment")]
    Comment,
    #[error("modern fingerprint image budget exceeded")]
    ImageLimit,
    #[error("image encoding conflicts with fingerprint metadata")]
    ImageEncoding,
    #[error("native image inspection is unavailable for this encoding")]
    UnsupportedInspection,
    #[error("image inspection failed: {0}")]
    Inspection(#[from] crate::displayed_image_error::DisplayedImageErrorReason),
    #[error("image header conflicts with fingerprint metadata")]
    ImageHeaderMismatch,
    #[error("coordinate exceeds inspected image dimensions")]
    CoordinateBounds,
    #[error("DG3 requires one individual fingerprint per template")]
    Dg3Image,
    #[error("finger position conflicts with biometric header")]
    Subtype,
    #[error("modern fingerprint byte budget exceeded")]
    TooLarge,
    #[error("modern fingerprint work budget exceeded")]
    NodeLimit,
    #[error("bounded modern fingerprint allocation failed")]
    Allocation,
    #[error("modern fingerprint arithmetic overflow")]
    Arithmetic,
}
