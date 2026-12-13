// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::ber_tlv_error::BerTlvErrorReason;
use crate::passport::{DataGroupId, ErrorReason, LdsErrorReason};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DataGroupValidationError {
    #[error("invalid common biometric metadata: {0}")]
    CommonBiometric(#[from] crate::common_biometric_error::CommonBiometricErrorReason),
    #[error("invalid modern face data: {0}")]
    ModernFace(#[from] crate::modern_face_error::ModernFaceErrorReason),
    #[error("invalid modern fingerprint data: {0}")]
    ModernFinger(#[from] crate::modern_finger_error::ModernFingerErrorReason),
    #[error("invalid modern iris data: {0}")]
    ModernIris(#[from] crate::modern_iris_error::ModernIrisErrorReason),
    #[error("invalid iris record: {0}")]
    Iris(#[from] crate::iris_error::IrisErrorReason),
    #[error("invalid fingerprint record: {0}")]
    Finger(#[from] crate::finger_error::FingerErrorReason),
    #[error("invalid security information: {0}")]
    SecurityInfo(#[from] crate::security_info_error::SecurityInfoErrorReason),
    #[error("invalid face record: {0}")]
    Face(#[from] crate::face_error::FaceErrorReason),
    #[error("invalid biometric container: {0}")]
    Biometric(#[from] crate::biometric_error::BiometricErrorReason),
    #[error("invalid displayed image: {0}")]
    DisplayedImage(#[from] crate::displayed_image_error::DisplayedImageErrorReason),
    #[error("invalid additional details: {0}")]
    Details(#[from] crate::detail_error::DetailErrorReason),
    #[error("invalid MRZ: {0}")]
    Mrz(#[from] crate::mrz_error::MrzErrorReason),
    #[error("invalid LDS metadata: {0}")]
    Lds(#[from] LdsErrorReason),
    #[error("payload is empty")]
    EmptyPayload,
    #[error("tag not valid at current parser position")]
    TagNotValid,
    #[error("invalid BER-TLV encoding: {0}")]
    InvalidBerTlv(crate::validation_context::ValidationContext),
    #[error("invalid BER-TLV encoding: {0}")]
    BerTlv(BerTlvErrorReason),
    #[error("invalid BER-TLV boundary: {0}")]
    BerTlvBoundary(ErrorReason),
    #[error(
        "invalid response in {data_group}: expected tag {expected_tag:#x}, actual tag {actual_tag:#x}"
    )]
    InvalidResponse {
        data_group: DataGroupId,
        expected_tag: u32,
        actual_tag: u32,
    },
    #[error("unexpected top-level tag: expected {expected:#x}, found {actual:#x}")]
    UnexpectedTag { expected: u32, actual: u32 },
    #[error("missing required child tag: {0:#x}")]
    MissingRequiredChildTag(u32),
    #[error("invalid data content: {0}")]
    InvalidContent(crate::validation_context::ValidationContext),
    #[error("invalid structure: {0}")]
    InvalidStructure(crate::validation_context::ValidationContext),
    #[error("length mismatch for {field}: expected {expected}, actual {actual}")]
    LengthMismatch {
        field: crate::validation_context::ValidationContext,
        expected: usize,
        actual: usize,
    },
    #[error("length below minimum for {field}: minimum {minimum}, actual {actual}")]
    LengthBelowMinimum {
        field: crate::validation_context::ValidationContext,
        minimum: usize,
        actual: usize,
    },
    #[error("length above maximum for {field}: maximum {maximum}, actual {actual}")]
    LengthAboveMaximum {
        field: crate::validation_context::ValidationContext,
        maximum: usize,
        actual: usize,
    },
    #[error("arithmetic overflow while processing {0}")]
    ArithmeticOverflow(crate::validation_context::ValidationContext),
    #[error("unknown image format")]
    UnknownImageFormat,
    #[error("cannot decode ASN.1 length")]
    CannotDecodeAsn1Length,
    #[error("invalid ASN.1 value")]
    InvalidAsn1Value,
    #[error("missing mandatory fields")]
    MissingMandatoryFields,
    #[error("unsupported data group")]
    UnsupportedDataGroup,
    #[error("data group not read")]
    DataGroupNotRead,
    #[error("unknown data group tag: {0:#x}")]
    UnknownTag(u32),
    #[error("SOD trust precheck failed: {0}")]
    SodTrustPrecheck(crate::validation_context::ValidationContext),
}

impl DataGroupValidationError {
    #[must_use]
    pub fn stable_code(&self) -> &'static str {
        self.contract_reason().stable_code()
    }

    /// Return the schema-owned boundary reason without exposing error context.
    #[must_use]
    pub fn contract_reason(&self) -> rmrtd_proto::ValidationFailure {
        match self {
            Self::CommonBiometric(_) => rmrtd_proto::ValidationFailure::DgInvalidCommonBiometric,
            Self::ModernFace(_) => rmrtd_proto::ValidationFailure::DgInvalidModernFace,
            Self::ModernFinger(_) => rmrtd_proto::ValidationFailure::DgInvalidModernFinger,
            Self::ModernIris(_) => rmrtd_proto::ValidationFailure::DgInvalidModernIris,
            Self::Iris(_) => rmrtd_proto::ValidationFailure::DgInvalidIrisRecord,
            Self::Finger(_) => rmrtd_proto::ValidationFailure::DgInvalidFingerRecord,
            Self::Face(_) => rmrtd_proto::ValidationFailure::DgInvalidFaceRecord,
            Self::SecurityInfo(_) => rmrtd_proto::ValidationFailure::DgInvalidSecurityInfo,
            Self::Biometric(_) => rmrtd_proto::ValidationFailure::DgInvalidBiometricContainer,
            Self::DisplayedImage(_) => rmrtd_proto::ValidationFailure::DgInvalidDisplayedImage,
            Self::Details(_) => rmrtd_proto::ValidationFailure::DgInvalidAdditionalDetails,
            Self::Mrz(_) => rmrtd_proto::ValidationFailure::DgInvalidMrz,
            Self::Lds(_) => rmrtd_proto::ValidationFailure::DgInvalidLdsMetadata,
            Self::EmptyPayload => rmrtd_proto::ValidationFailure::DgEmptyPayload,
            Self::TagNotValid => rmrtd_proto::ValidationFailure::DgTagNotValid,
            Self::InvalidBerTlv(_) | Self::BerTlvBoundary(_) | Self::BerTlv(_) => {
                rmrtd_proto::ValidationFailure::DgInvalidBerTlv
            }
            Self::InvalidResponse { .. } => rmrtd_proto::ValidationFailure::DgInvalidResponse,
            Self::UnexpectedTag { .. } => rmrtd_proto::ValidationFailure::DgUnexpectedTag,
            Self::MissingRequiredChildTag(_) => {
                rmrtd_proto::ValidationFailure::DgMissingRequiredChildTag
            }
            Self::InvalidContent(_) => rmrtd_proto::ValidationFailure::DgInvalidContent,
            Self::InvalidStructure(_) => rmrtd_proto::ValidationFailure::DgInvalidStructure,
            Self::LengthMismatch { .. } => rmrtd_proto::ValidationFailure::DgLengthMismatch,
            Self::LengthBelowMinimum { .. } => rmrtd_proto::ValidationFailure::DgLengthBelowMinimum,
            Self::LengthAboveMaximum { .. } => rmrtd_proto::ValidationFailure::DgLengthAboveMaximum,
            Self::ArithmeticOverflow(_) => rmrtd_proto::ValidationFailure::DgArithmeticOverflow,
            Self::UnknownImageFormat => rmrtd_proto::ValidationFailure::DgUnknownImageFormat,
            Self::CannotDecodeAsn1Length => {
                rmrtd_proto::ValidationFailure::DgCannotDecodeAsn1Length
            }
            Self::InvalidAsn1Value => rmrtd_proto::ValidationFailure::DgInvalidAsn1Value,
            Self::MissingMandatoryFields => {
                rmrtd_proto::ValidationFailure::DgMissingMandatoryFields
            }
            Self::UnsupportedDataGroup => rmrtd_proto::ValidationFailure::DgUnsupportedDataGroup,
            Self::DataGroupNotRead => rmrtd_proto::ValidationFailure::DgDataGroupNotRead,
            Self::UnknownTag(_) => rmrtd_proto::ValidationFailure::DgUnknownTag,
            Self::SodTrustPrecheck(_) => rmrtd_proto::ValidationFailure::DgSodTrustPrecheck,
        }
    }
}
