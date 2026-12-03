// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::dg2::Dg2Validation;

/// Semantic face-image metadata derived from DG2 numeric fields.
/// Structured biometric descriptors retained separately from image bytes.
#[derive(Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct FaceImageInfo {
    pub expression: Option<FaceImageExpression>,
    pub eye_color: Option<FaceImageEyeColor>,
    pub face_image_type: Option<FaceImageType>,
    pub features: Option<FaceImageFeatures>,
    /// Complete property mask. The feature field represents a single named bit.
    pub property_mask: u32,
    pub hair_color: Option<FaceImageHairColor>,
    pub image_color_space: Option<FaceImageColorSpace>,
    pub image_data_type: Option<FaceImageDataType>,
    pub source_type: Option<FaceImageSourceType>,
}

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct FaceImageInfoCodes {
    pub expression: u16,
    pub eye_color: u8,
    pub face_image_type: u8,
    pub features: u32,
    pub hair_color: u8,
    pub image_color_space: u8,
    pub image_data_type: u8,
    pub source_type: u8,
}

impl FaceImageInfo {
    #[must_use]
    pub fn from_dg2(dg2: &Dg2Validation) -> Self {
        // Preserve the cached projection: modern attributes use different
        // vocabularies and must not be interpreted as first-edition codes.
        dg2.face_image_info.clone()
    }

    #[must_use]
    pub fn from_codes(codes: FaceImageInfoCodes) -> Self {
        Self {
            expression: FaceImageExpression::from_code(codes.expression),
            eye_color: FaceImageEyeColor::from_code(codes.eye_color),
            face_image_type: FaceImageType::from_code(codes.face_image_type),
            features: FaceImageFeatures::from_code(codes.features),
            property_mask: codes.features,
            hair_color: FaceImageHairColor::from_code(codes.hair_color),
            image_color_space: FaceImageColorSpace::from_code(codes.image_color_space),
            image_data_type: FaceImageDataType::from_code(codes.image_data_type),
            source_type: FaceImageSourceType::from_code(codes.source_type),
        }
    }

    pub fn properties(
        &self,
    ) -> Result<crate::models::face_record::FaceProperties, crate::errors::FaceErrorReason> {
        crate::models::face_record::FaceProperties::from_bits(self.property_mask)
    }
}

/// ISO 19794-5 expression code (Section 5.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u16)]
pub enum FaceImageExpression {
    Unspecified = 0x0000,
    Neutral = 0x0001,
    SmileClosed = 0x0002,
    SmileOpen = 0x0003,
    RaisedEyebrows = 0x0004,
    EyesLookingAway = 0x0005,
    Squinting = 0x0006,
    Frowning = 0x0007,
}

impl FaceImageExpression {
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0000 => Some(Self::Unspecified),
            0x0001 => Some(Self::Neutral),
            0x0002 => Some(Self::SmileClosed),
            0x0003 => Some(Self::SmileOpen),
            0x0004 => Some(Self::RaisedEyebrows),
            0x0005 => Some(Self::EyesLookingAway),
            0x0006 => Some(Self::Squinting),
            0x0007 => Some(Self::Frowning),
            _ => None,
        }
    }
}

/// ISO 19794-5 eye color code (Section 5.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u8)]
pub enum FaceImageEyeColor {
    Unspecified = 0x00,
    Black = 0x01,
    Blue = 0x02,
    Brown = 0x03,
    Gray = 0x04,
    Green = 0x05,
    MultiColored = 0x06,
    Pink = 0x07,
    Unknown = 0xFF,
}

impl FaceImageEyeColor {
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Unspecified),
            0x01 => Some(Self::Black),
            0x02 => Some(Self::Blue),
            0x03 => Some(Self::Brown),
            0x04 => Some(Self::Gray),
            0x05 => Some(Self::Green),
            0x06 => Some(Self::MultiColored),
            0x07 => Some(Self::Pink),
            0xFF => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// ISO 19794-5 face image type code (Section 5.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u8)]
pub enum FaceImageType {
    Basic = 0x00,
    FullFrontal = 0x01,
    TokenFrontal = 0x02,
}

impl FaceImageType {
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Basic),
            0x01 => Some(Self::FullFrontal),
            0x02 => Some(Self::TokenFrontal),
            _ => None,
        }
    }
}

/// ISO 19794-5 feature flags (Section 5.5.6).
/// Recognize exact registered feature codes; combined or unknown codes remain unclassified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u32)]
pub enum FaceImageFeatures {
    FeaturesAreSpecified = 0x000001,
    Glasses = 0x000002,
    Moustache = 0x000004,
    Beard = 0x000008,
    TeethVisible = 0x000010,
    Blink = 0x000020,
    MouthOpen = 0x000040,
    LeftEyePatch = 0x000080,
    RightEyePatch = 0x000100,
    DarkGlasses = 0x000200,
    DistortingMedicalCondition = 0x000400,
}

impl FaceImageFeatures {
    pub fn code(self) -> u32 {
        match self {
            Self::FeaturesAreSpecified => 1,
            Self::Glasses => 2,
            Self::Moustache => 4,
            Self::Beard => 8,
            Self::TeethVisible => 16,
            Self::Blink => 32,
            Self::MouthOpen => 64,
            Self::LeftEyePatch => 128,
            Self::RightEyePatch => 256,
            Self::DarkGlasses => 512,
            Self::DistortingMedicalCondition => 1024,
        }
    }
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            0x000001 => Some(Self::FeaturesAreSpecified),
            0x000002 => Some(Self::Glasses),
            0x000004 => Some(Self::Moustache),
            0x000008 => Some(Self::Beard),
            0x000010 => Some(Self::TeethVisible),
            0x000020 => Some(Self::Blink),
            0x000040 => Some(Self::MouthOpen),
            0x000080 => Some(Self::LeftEyePatch),
            0x000100 => Some(Self::RightEyePatch),
            0x000200 => Some(Self::DarkGlasses),
            0x000400 => Some(Self::DistortingMedicalCondition),
            _ => None,
        }
    }
}

/// ISO 19794-5 hair color code (Section 5.5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u8)]
pub enum FaceImageHairColor {
    Unspecified = 0x00,
    Bald = 0x01,
    Black = 0x02,
    Blonde = 0x03,
    Brown = 0x04,
    Gray = 0x05,
    White = 0x06,
    Red = 0x07,
    Green = 0x08,
    Blue = 0x09,
    Unknown = 0xFF,
}

impl FaceImageHairColor {
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Unspecified),
            0x01 => Some(Self::Bald),
            0x02 => Some(Self::Black),
            0x03 => Some(Self::Blonde),
            0x04 => Some(Self::Brown),
            0x05 => Some(Self::Gray),
            0x06 => Some(Self::White),
            0x07 => Some(Self::Red),
            0x08 => Some(Self::Green),
            0x09 => Some(Self::Blue),
            0xFF => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// ISO 19794-5 color-space code (Section 5.7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u8)]
pub enum FaceImageColorSpace {
    Unspecified = 0x00,
    Rgb24 = 0x01,
    Yuv422 = 0x02,
    Gray8 = 0x03,
    Other = 0x04,
}

impl FaceImageColorSpace {
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Unspecified),
            0x01 => Some(Self::Rgb24),
            0x02 => Some(Self::Yuv422),
            0x03 => Some(Self::Gray8),
            0x04 => Some(Self::Other),
            _ => None,
        }
    }
}

/// ISO 19794-5 image-data type code (Section 5.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u8)]
pub enum FaceImageDataType {
    Jpeg = 0x00,
    Jpeg2000 = 0x01,
}

impl FaceImageDataType {
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Jpeg),
            0x01 => Some(Self::Jpeg2000),
            _ => None,
        }
    }
}

/// ISO 19794-5 source-type code (Section 5.7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize)]
#[repr(u8)]
pub enum FaceImageSourceType {
    Unspecified = 0x00,
    StaticPhotoUnknownSource = 0x01,
    StaticPhotoDigitalCam = 0x02,
    StaticPhotoScanner = 0x03,
    VideoFrameUnknownSource = 0x04,
    VideoFrameAnalogCam = 0x05,
    VideoFrameDigitalCam = 0x06,
    Unknown = 0x07,
}

impl FaceImageSourceType {
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Unspecified),
            0x01 => Some(Self::StaticPhotoUnknownSource),
            0x02 => Some(Self::StaticPhotoDigitalCam),
            0x03 => Some(Self::StaticPhotoScanner),
            0x04 => Some(Self::VideoFrameUnknownSource),
            0x05 => Some(Self::VideoFrameAnalogCam),
            0x06 => Some(Self::VideoFrameDigitalCam),
            0x07 => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl std::fmt::Debug for FaceImageInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceImageInfo([REDACTED])")
    }
}

impl std::fmt::Debug for FaceImageInfoCodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceImageInfoCodes([REDACTED])")
    }
}
