// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FingerErrorReason {
    #[error("truncated fingerprint record")]
    Truncated,
    #[error("invalid FIR identifier")]
    Identifier,
    #[error("unsupported fingerprint record version")]
    Version,
    #[error("fingerprint record length mismatch")]
    RecordLength,
    #[error("fingerprint image length mismatch")]
    ImageLength,
    #[error("invalid fingerprint image count")]
    ImageCount,
    #[error("reserved fingerprint field is set")]
    Reserved,
    #[error("invalid capture device code")]
    CaptureDevice,
    #[error("unsupported acquisition level")]
    AcquisitionLevel,
    #[error("invalid resolution units")]
    ScaleUnits,
    #[error("inconsistent fingerprint resolution")]
    Resolution,
    #[error("invalid grayscale depth")]
    Depth,
    #[error("unsupported fingerprint compression")]
    Compression,
    #[error("invalid finger or palm position")]
    Position,
    #[error("inconsistent fingerprint views")]
    Views,
    #[error("invalid fingerprint quality code")]
    Quality,
    #[error("invalid fingerprint impression code")]
    Impression,
    #[error("invalid fingerprint dimensions")]
    Dimensions,
    #[error("fingerprint dimensions exceed policy")]
    DimensionLimit,
    #[error("fingerprint byte budget exceeded")]
    TooLarge,
    #[error("image encoding conflicts with fingerprint metadata")]
    ImageEncoding,
    #[error("raw grayscale value exceeds declared depth")]
    PixelValue,
    #[error("image header conflicts with fingerprint metadata")]
    ImageHeaderMismatch,
    #[error("native inspection unavailable for this encoding")]
    UnsupportedInspection,
    #[error("image inspection failed: {0}")]
    Inspection(crate::displayed_image_error::DisplayedImageErrorReason),
    #[error("unsupported DG3 biometric format")]
    Format,
    #[error("DG3 requires one individual fingerprint per template")]
    Dg3Image,
    #[error("finger position conflicts with biometric header")]
    Subtype,
    #[error("allocation failed")]
    Allocation,
    #[error("fingerprint arithmetic overflow")]
    Arithmetic,
}
