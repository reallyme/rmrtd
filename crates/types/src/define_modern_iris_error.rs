// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ModernIrisErrorReason {
    #[error("invalid modern iris schema: {0}")]
    Common(#[from] crate::common_biometric_error::CommonBiometricErrorReason),
    #[error("unrecognized modern iris code")]
    EnumCode,
    #[error("modern iris value outside its range")]
    Range,
    #[error("unsupported iris publication year")]
    Version,
    #[error("invalid representation count")]
    RepresentationCount,
    #[error("inverted localisation interval")]
    LocalisationOrder,
    #[error("image encoding conflicts with iris metadata")]
    ImageEncoding,
    #[error("modern iris image budget exceeded")]
    ImageLimit,
    #[error("native inspection is unavailable for this iris encoding or depth")]
    UnsupportedInspection,
    #[error("image header conflicts with iris metadata")]
    ImageHeaderMismatch,
    #[error("image inspection failed: {0}")]
    Inspection(#[from] crate::displayed_image_error::DisplayedImageErrorReason),
    #[error("DG4 requires one coherent eye per template")]
    Dg4Eye,
    #[error("iris eye conflicts with biometric header")]
    Subtype,
    #[error("modern iris byte budget exceeded")]
    TooLarge,
    #[error("modern iris work budget exceeded")]
    NodeLimit,
    #[error("bounded modern iris allocation failed")]
    Allocation,
    #[error("modern iris arithmetic overflow")]
    Arithmetic,
}
