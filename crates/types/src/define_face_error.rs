// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FaceErrorReason {
    #[error("truncated face record")]
    Truncated,
    #[error("invalid FAC identifier")]
    Identifier,
    #[error("unsupported face record version")]
    Version,
    #[error("face record length mismatch")]
    RecordLength,
    #[error("face image length mismatch")]
    ImageLength,
    #[error("invalid face image count")]
    ImageCount,
    #[error("too many facial landmarks")]
    LandmarkCount,
    #[error("invalid facial landmark type")]
    LandmarkType,
    #[error("unsupported facial landmark code")]
    LandmarkCode,
    #[error("facial landmark outside image")]
    LandmarkPosition,
    #[error("invalid sex code")]
    Sex,
    #[error("invalid eye colour code")]
    EyeColour,
    #[error("invalid hair colour code")]
    HairColour,
    #[error("invalid face property mask")]
    Properties,
    #[error("invalid expression code")]
    Expression,
    #[error("invalid pose angle")]
    Pose,
    #[error("invalid pose uncertainty")]
    PoseUncertainty,
    #[error("unsupported face image type")]
    ImageType,
    #[error("unsupported face image encoding")]
    ImageEncoding,
    #[error("invalid face image dimensions")]
    Dimensions,
    #[error("face image dimensions exceed policy")]
    DimensionLimit,
    #[error("invalid colour space code")]
    ColourSpace,
    #[error("invalid source type code")]
    SourceType,
    #[error("quality field must be unspecified")]
    Quality,
    #[error("face record exceeds byte budget")]
    RecordTooLarge,
    #[error("face image exceeds byte budget")]
    ImageTooLarge,
    #[error("image header conflicts with face metadata")]
    ImageHeaderMismatch,
    #[error("image inspection failed: {0}")]
    Inspection(crate::displayed_image_error::DisplayedImageErrorReason),
    #[error("allocation failed")]
    AllocationFailed,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}
