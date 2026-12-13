// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::FaceEnumDomain;
use crate::models::iso39794_common::BlockKind;
// Schema and field identifiers contain no received holder data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceBlockKind {
    Data,
    Representation,
    Image2D,
    Information2D,
    Capture2D,
    CaptureDevice,
    Spectral,
    Identity,
    Expression,
    Properties,
    Processing,
    Pose,
    Angle,
    ImageSize,
    Measurements,
    ColourMapping,
    ColourEntry,
    Coordinates2D,
    Coordinates3D,
    Texture,
    Landmark,
    LandmarkKind,
    LandmarkCoordinates,
    AnthropometricLandmark,
    ImageRepresentation,
    Enumeration(FaceEnumDomain),
    RepresentationList,
    LandmarkList,
    Coordinate2DList,
    ColourEntryList,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceFieldName {
    Version,
    Representations,
    RepresentationId,
    ImageRepresentation,
    CaptureDate,
    Quality,
    Pad,
    SessionId,
    DerivedFrom,
    CaptureDevice,
    Identity,
    Landmarks,
    ImageBytes,
    Information2D,
    Capture2D,
    ImageFormat,
    ImageKind,
    Processing,
    LossyAttempts,
    CameraDistance,
    SensorDiagonal,
    LensFocalLength,
    ImageSize,
    Measurements,
    ColourSpace,
    ColourMapping,
    Spectral,
    CaptureTechnology,
    Model,
    Certifications,
    WhiteLight,
    NearInfrared,
    Thermal,
    Gender,
    EyeColour,
    HairColour,
    SubjectHeight,
    Properties,
    Expression,
    Pose,
    Neutral,
    Smile,
    RaisedEyebrows,
    EyesLookingAway,
    Squinting,
    Frowning,
    Glasses,
    Moustache,
    Beard,
    TeethVisible,
    PupilOrIrisNotVisible,
    MouthOpen,
    LeftEyePatch,
    RightEyePatch,
    DarkGlasses,
    BiometricAbsent,
    HeadCoveringsPresent,
    Rotated,
    Cropped,
    DownSampled,
    WhiteBalanceAdjusted,
    MultiplyCompressed,
    Interpolated,
    ContrastStretched,
    PoseCorrected,
    MultiViewImage,
    AgeProgressed,
    SuperResolutionProcessed,
    Normalised,
    Yaw,
    Pitch,
    Roll,
    AngleValue,
    AngleUncertainty,
    Width,
    Height,
    HeadWidth,
    InterEyeDistance,
    EyeToMouthDistance,
    HeadLength,
    ColourSchema,
    ColourEntries,
    ColourDefinition,
    ColourValue,
    X,
    Y,
    Z,
    UInPixel,
    VInPixel,
    LandmarkKind,
    LandmarkCoordinates,
    ChoiceValue,
    Base,
    MpegFeaturePoint,
    Anthropometric,
    AnthropometricName,
    AnthropometricPointName,
    AnthropometricPointId,
    Cartesian2D,
    TextureCoordinates,
    Cartesian3D,
    Image2D,
}
#[derive(Clone, Copy)]
pub(super) enum Rule {
    Boolean,
    Unsigned(u32, Option<u32>),
    Angle,
    Octets,
    Image,
    Block(FaceBlockKind),
    List(FaceBlockKind),
    Common(BlockKind),
    Enumeration(FaceEnumDomain),
}
impl Rule {
    pub fn constructed(self) -> bool {
        !matches!(
            self,
            Self::Boolean | Self::Unsigned(..) | Self::Angle | Self::Octets | Self::Image
        )
    }
}
pub(super) struct Spec {
    pub name: FaceFieldName,
    pub rule: Rule,
    pub required: bool,
}
impl Spec {
    const fn new(name: FaceFieldName, rule: Rule, required: bool) -> Self {
        Self {
            name,
            rule,
            required,
        }
    }
}
pub(super) fn sequence(kind: FaceBlockKind) -> Option<(&'static [Spec], bool)> {
    use BlockKind as C;
    use FaceBlockKind as K;
    use FaceEnumDomain as D;
    use FaceFieldName as N;
    use Rule::{Angle, Block, Boolean, Common, Enumeration, Image, List, Octets, Unsigned};
    Some(match kind {
        K::Data => (
            const {
                &[
                    Spec::new(N::Version, Common(C::Version), true),
                    Spec::new(N::Representations, List(K::Representation), true),
                ]
            },
            true,
        ),
        K::Representation => (
            const {
                &[
                    Spec::new(N::RepresentationId, Unsigned(0, None), true),
                    Spec::new(N::ImageRepresentation, Block(K::ImageRepresentation), true),
                    Spec::new(N::CaptureDate, Common(C::DateTime), false),
                    Spec::new(N::Quality, Common(C::QualityList), false),
                    Spec::new(N::Pad, Common(C::PadData), false),
                    Spec::new(N::SessionId, Unsigned(0, None), false),
                    Spec::new(N::DerivedFrom, Unsigned(0, None), false),
                    Spec::new(N::CaptureDevice, Block(K::CaptureDevice), false),
                    Spec::new(N::Identity, Block(K::Identity), false),
                    Spec::new(N::Landmarks, List(K::Landmark), false),
                ]
            },
            true,
        ),
        K::Image2D => (
            const {
                &[
                    Spec::new(N::ImageBytes, Image, true),
                    Spec::new(N::Information2D, Block(K::Information2D), true),
                    Spec::new(N::Capture2D, Block(K::Capture2D), false),
                ]
            },
            true,
        ),
        K::Information2D => (
            const {
                &[
                    Spec::new(N::ImageFormat, Enumeration(D::ImageFormat), true),
                    Spec::new(N::ImageKind, Enumeration(D::ImageKind), false),
                    Spec::new(N::Processing, Block(K::Processing), false),
                    Spec::new(N::LossyAttempts, Enumeration(D::LossyAttempts), false),
                    Spec::new(N::CameraDistance, Unsigned(0, Some(50000)), false),
                    Spec::new(N::SensorDiagonal, Unsigned(0, Some(2000)), false),
                    Spec::new(N::LensFocalLength, Unsigned(0, Some(2000)), false),
                    Spec::new(N::ImageSize, Block(K::ImageSize), false),
                    Spec::new(N::Measurements, Block(K::Measurements), false),
                    Spec::new(N::ColourSpace, Enumeration(D::ColourSpace), false),
                    Spec::new(N::ColourMapping, Block(K::ColourMapping), false),
                ]
            },
            true,
        ),
        K::Capture2D => (
            const {
                &[
                    Spec::new(N::Spectral, Block(K::Spectral), false),
                    Spec::new(
                        N::CaptureTechnology,
                        Enumeration(D::CaptureTechnology),
                        false,
                    ),
                ]
            },
            true,
        ),
        K::CaptureDevice => (
            const {
                &[
                    Spec::new(N::Model, Common(C::Registry), false),
                    Spec::new(N::Certifications, Common(C::RegistryList), false),
                ]
            },
            true,
        ),
        K::Spectral => (
            const {
                &[
                    Spec::new(N::WhiteLight, Boolean, false),
                    Spec::new(N::NearInfrared, Boolean, false),
                    Spec::new(N::Thermal, Boolean, false),
                ]
            },
            true,
        ),
        K::Identity => (
            const {
                &[
                    Spec::new(N::Gender, Enumeration(D::Gender), false),
                    Spec::new(N::EyeColour, Enumeration(D::EyeColour), false),
                    Spec::new(N::HairColour, Enumeration(D::HairColour), false),
                    Spec::new(N::SubjectHeight, Unsigned(1, Some(65535)), false),
                    Spec::new(N::Properties, Block(K::Properties), false),
                    Spec::new(N::Expression, Block(K::Expression), false),
                    Spec::new(N::Pose, Block(K::Pose), false),
                ]
            },
            true,
        ),
        K::Expression => (
            const {
                &[
                    Spec::new(N::Neutral, Boolean, false),
                    Spec::new(N::Smile, Boolean, false),
                    Spec::new(N::RaisedEyebrows, Boolean, false),
                    Spec::new(N::EyesLookingAway, Boolean, false),
                    Spec::new(N::Squinting, Boolean, false),
                    Spec::new(N::Frowning, Boolean, false),
                ]
            },
            true,
        ),
        K::Properties => (
            const {
                &[
                    Spec::new(N::Glasses, Boolean, false),
                    Spec::new(N::Moustache, Boolean, false),
                    Spec::new(N::Beard, Boolean, false),
                    Spec::new(N::TeethVisible, Boolean, false),
                    Spec::new(N::PupilOrIrisNotVisible, Boolean, false),
                    Spec::new(N::MouthOpen, Boolean, false),
                    Spec::new(N::LeftEyePatch, Boolean, false),
                    Spec::new(N::RightEyePatch, Boolean, false),
                    Spec::new(N::DarkGlasses, Boolean, false),
                    Spec::new(N::BiometricAbsent, Boolean, false),
                    Spec::new(N::HeadCoveringsPresent, Boolean, false),
                ]
            },
            true,
        ),
        K::Processing => (
            const {
                &[
                    Spec::new(N::Rotated, Boolean, false),
                    Spec::new(N::Cropped, Boolean, false),
                    Spec::new(N::DownSampled, Boolean, false),
                    Spec::new(N::WhiteBalanceAdjusted, Boolean, false),
                    Spec::new(N::MultiplyCompressed, Boolean, false),
                    Spec::new(N::Interpolated, Boolean, false),
                    Spec::new(N::ContrastStretched, Boolean, false),
                    Spec::new(N::PoseCorrected, Boolean, false),
                    Spec::new(N::MultiViewImage, Boolean, false),
                    Spec::new(N::AgeProgressed, Boolean, false),
                    Spec::new(N::SuperResolutionProcessed, Boolean, false),
                    Spec::new(N::Normalised, Boolean, false),
                ]
            },
            true,
        ),
        K::Pose => (
            const {
                &[
                    Spec::new(N::Yaw, Block(K::Angle), false),
                    Spec::new(N::Pitch, Block(K::Angle), false),
                    Spec::new(N::Roll, Block(K::Angle), false),
                ]
            },
            false,
        ),
        K::Angle => (
            const {
                &[
                    Spec::new(N::AngleValue, Angle, true),
                    Spec::new(N::AngleUncertainty, Unsigned(0, Some(180)), false),
                ]
            },
            true,
        ),
        K::ImageSize => (
            const {
                &[
                    Spec::new(N::Width, Unsigned(0, Some(65535)), true),
                    Spec::new(N::Height, Unsigned(0, Some(65535)), true),
                ]
            },
            false,
        ),
        K::Measurements => (
            const {
                &[
                    Spec::new(N::HeadWidth, Unsigned(0, None), false),
                    Spec::new(N::InterEyeDistance, Unsigned(0, None), false),
                    Spec::new(N::EyeToMouthDistance, Unsigned(0, None), false),
                    Spec::new(N::HeadLength, Unsigned(0, None), false),
                ]
            },
            true,
        ),
        K::ColourMapping => (
            const {
                &[
                    Spec::new(N::ColourSchema, Octets, false),
                    Spec::new(N::ColourEntries, List(K::ColourEntry), false),
                ]
            },
            true,
        ),
        K::ColourEntry => (
            const {
                &[
                    Spec::new(N::ColourDefinition, Octets, false),
                    Spec::new(N::ColourValue, Octets, false),
                ]
            },
            true,
        ),
        K::Coordinates2D => (
            const {
                &[
                    Spec::new(N::X, Unsigned(0, Some(65535)), true),
                    Spec::new(N::Y, Unsigned(0, Some(65535)), true),
                ]
            },
            false,
        ),
        K::Coordinates3D => (
            const {
                &[
                    Spec::new(N::X, Unsigned(0, Some(65535)), true),
                    Spec::new(N::Y, Unsigned(0, Some(65535)), true),
                    Spec::new(N::Z, Unsigned(0, Some(65535)), true),
                ]
            },
            false,
        ),
        K::Texture => (
            const {
                &[
                    Spec::new(N::UInPixel, Unsigned(0, None), true),
                    Spec::new(N::VInPixel, Unsigned(0, None), true),
                ]
            },
            false,
        ),
        K::Landmark => (
            const {
                &[
                    Spec::new(N::LandmarkKind, Block(K::LandmarkKind), true),
                    Spec::new(N::LandmarkCoordinates, Block(K::LandmarkCoordinates), false),
                ]
            },
            true,
        ),
        _ => return None,
    })
}
