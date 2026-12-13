// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    ATTRIBUTES_BYTES, ColourSpaceCode, ExpressionCode, FaceProperties, FaceSex, MAX_FACE_DIMENSION,
    MAX_FACE_PIXELS, SourceTypeCode,
};
use crate::errors::FaceErrorReason as Reason;
use crate::models::{FaceImageDataType, FaceImageEyeColor, FaceImageHairColor, FaceImageType};
use zeroize::Zeroizing;
pub struct FaceImageHeaderView<'a> {
    facial: &'a [u8],
    image: &'a [u8],
}
impl<'a> FaceImageHeaderView<'a> {
    pub(super) fn read(facial: &'a [u8], image: &'a [u8]) -> Result<Self, Reason> {
        if facial.len() != 14 || image.len() != 12 {
            return Err(Reason::Truncated);
        }
        Ok(Self { facial, image })
    }
    pub(super) fn parse(facial: &'a [u8], image: &'a [u8]) -> Result<Self, Reason> {
        let view = Self::read(facial, image)?;
        view.validate_metadata()?;
        Ok(view)
    }
    /// Validate first-edition metadata independently of bounded field reading.
    pub fn validate_metadata(&self) -> Result<(), Reason> {
        let view = self;
        let facial = self.facial;
        view.sex()?;
        view.eye_colour()?;
        view.hair_colour()?;
        view.expression()?;
        view.colour_space()?;
        view.source_type()?;
        let properties = view.properties()?;
        // ISO/IEC 19794-5:2005 5.5.8–5.5.9 use different maxima for
        // encoded angles and uncertainty; zero means unspecified for both.
        if facial[8..11].iter().any(|v| *v > 180) {
            return Err(Reason::Pose);
        }
        if facial[11..14].iter().any(|v| *v > 181) {
            return Err(Reason::PoseUncertainty);
        }
        let kind = view.image_type()?;
        view.encoding()?;
        if view.width() == 0 || view.height() == 0 {
            return Err(Reason::Dimensions);
        }
        let pixels = u64::from(view.width())
            .checked_mul(u64::from(view.height()))
            .ok_or(Reason::ArithmeticOverflow)?;
        if view.width() > MAX_FACE_DIMENSION
            || view.height() > MAX_FACE_DIMENSION
            || pixels > MAX_FACE_PIXELS
        {
            return Err(Reason::DimensionLimit);
        }
        // ISO/IEC 19794-5:2005 5.5.6 disallows blink for frontal image types;
        // 5.7.8 reserves the quality field for unspecified (zero).
        if kind != FaceImageType::Basic
            && properties.contains(crate::models::FaceImageFeatures::Blink)
        {
            return Err(Reason::Properties);
        }
        if view.quality() != 0 {
            return Err(Reason::Quality);
        }
        Ok(())
    }
    pub fn sex(&self) -> Result<FaceSex, Reason> {
        FaceSex::from_code(self.sex_code())
    }
    pub fn sex_code(&self) -> u8 {
        self.facial[0]
    }
    pub fn eye_colour(&self) -> Result<FaceImageEyeColor, Reason> {
        FaceImageEyeColor::from_code(self.eye_colour_code()).ok_or(Reason::EyeColour)
    }
    pub fn eye_colour_code(&self) -> u8 {
        self.facial[1]
    }
    pub fn hair_colour(&self) -> Result<FaceImageHairColor, Reason> {
        // This first-edition profile supports the registered 0..7 and FF codes.
        let code = self.hair_colour_code();
        if !matches!(code, 0..=7 | 255) {
            return Err(Reason::HairColour);
        }
        FaceImageHairColor::from_code(code).ok_or(Reason::HairColour)
    }
    pub fn hair_colour_code(&self) -> u8 {
        self.facial[2]
    }
    pub fn property_bits(&self) -> u32 {
        u32::from_be_bytes([0, self.facial[3], self.facial[4], self.facial[5]])
    }
    pub fn properties(&self) -> Result<FaceProperties, Reason> {
        FaceProperties::from_bits(self.property_bits())
    }
    pub fn expression_code(&self) -> u16 {
        u16::from_be_bytes([self.facial[6], self.facial[7]])
    }
    pub fn expression(&self) -> Result<ExpressionCode, Reason> {
        ExpressionCode::from_code(self.expression_code())
    }
    pub fn pose(&self) -> FacePose {
        FacePose {
            angles: [self.facial[8], self.facial[9], self.facial[10]],
            uncertainties: [self.facial[11], self.facial[12], self.facial[13]],
        }
    }
    pub fn image_type_code(&self) -> u8 {
        self.image[0]
    }
    pub fn image_type(&self) -> Result<FaceImageType, Reason> {
        FaceImageType::from_code(self.image_type_code()).ok_or(Reason::ImageType)
    }
    pub fn encoding_code(&self) -> u8 {
        self.image[1]
    }
    pub fn encoding(&self) -> Result<FaceImageDataType, Reason> {
        FaceImageDataType::from_code(self.encoding_code()).ok_or(Reason::ImageEncoding)
    }
    pub fn width(&self) -> u16 {
        u16::from_be_bytes([self.image[2], self.image[3]])
    }
    pub fn height(&self) -> u16 {
        u16::from_be_bytes([self.image[4], self.image[5]])
    }
    pub fn colour_space_code(&self) -> u8 {
        self.image[6]
    }
    pub fn colour_space(&self) -> Result<ColourSpaceCode, Reason> {
        ColourSpaceCode::from_code(self.colour_space_code())
    }
    pub fn source_type_code(&self) -> u8 {
        self.image[7]
    }
    pub fn source_type(&self) -> Result<SourceTypeCode, Reason> {
        SourceTypeCode::from_code(self.source_type_code())
    }
    pub fn device_type(&self) -> u16 {
        u16::from_be_bytes([self.image[8], self.image[9]])
    }
    pub fn quality(&self) -> u16 {
        u16::from_be_bytes([self.image[10], self.image[11]])
    }
    pub fn facial_bytes(&self) -> &'a [u8] {
        self.facial
    }
    pub fn image_info_bytes(&self) -> &'a [u8] {
        self.image
    }
}
/// Encoded pose values retained without claiming a measured physical pose.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct FacePose {
    angles: [u8; 3],
    uncertainties: [u8; 3],
}
impl FacePose {
    pub fn encoded_angles(&self) -> &[u8; 3] {
        &self.angles
    }
    pub fn encoded_uncertainties(&self) -> &[u8; 3] {
        &self.uncertainties
    }
    pub fn angle_degrees(&self) -> [Option<i16>; 3] {
        self.angles.map(|v| match v {
            0 => None,
            1..=90 => Some((i16::from(v) - 1) * 2),
            91..=180 => Some((i16::from(v) - 181) * 2),
            _ => None,
        })
    }
    pub fn uncertainty_degrees(&self) -> [Option<u8>; 3] {
        self.uncertainties
            .map(|v| if v <= 181 { v.checked_sub(1) } else { None })
    }
}
// Cloning preserves independent erasing ownership of the fixed-size attributes.
#[derive(Clone)]
pub struct FaceImageHeader {
    raw: Zeroizing<[u8; ATTRIBUTES_BYTES]>,
}
impl FaceImageHeader {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        if raw.len() != ATTRIBUTES_BYTES {
            return Err(Reason::Truncated);
        }
        FaceImageHeaderView::parse(&raw[..14], &raw[14..])?;
        let mut protected = Zeroizing::new([0; ATTRIBUTES_BYTES]);
        protected.copy_from_slice(raw);
        Ok(Self { raw: protected })
    }
    pub fn view(&self) -> Result<FaceImageHeaderView<'_>, Reason> {
        FaceImageHeaderView::parse(&self.raw[..14], &self.raw[14..])
    }
}
impl zeroize::ZeroizeOnDrop for FaceImageHeader {}
impl std::fmt::Debug for FaceImageHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceImageHeader([REDACTED])")
    }
}
impl std::fmt::Debug for FaceImageHeaderView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceImageHeaderView([REDACTED])")
    }
}
impl std::fmt::Debug for FacePose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FacePose([REDACTED])")
    }
}
