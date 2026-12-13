// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::adapt_models::{enum_value, schema_serde};
use crate::dg::hash::DataGroupHash;
use crate::errors::ErrorReason;
use crate::models::{
    FaceImageColorSpace, FaceImageDataType, FaceImageExpression, FaceImageEyeColor,
    FaceImageFeatures, FaceImageHairColor, FaceImageInfo, FaceImageInfoCodes, FaceImageSourceType,
    FaceImageType,
};
use rmrtd_proto::{metadata as wire, metadata_json as json};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

schema_serde!(FaceImageInfo, json::FaceImageInfo, wire::FaceImageInfo);

impl From<&FaceImageInfo> for json::FaceImageInfo {
    fn from(value: &FaceImageInfo) -> Self {
        Self {
            expression: value
                .expression
                .map(|entry| json::face_image_expression::Value::from(entry).into()),
            eye_color: value
                .eye_color
                .map(|entry| json::face_image_eye_color::Value::from(entry).into()),
            face_image_type: value
                .face_image_type
                .map(|entry| json::face_image_type::Value::from(entry).into()),
            features: value
                .features
                .map(|entry| json::face_image_features::Value::from(entry).into()),
            property_mask: value.property_mask,
            hair_color: value
                .hair_color
                .map(|entry| json::face_image_hair_color::Value::from(entry).into()),
            image_color_space: value
                .image_color_space
                .map(|entry| json::face_image_color_space::Value::from(entry).into()),
            image_data_type: value
                .image_data_type
                .map(|entry| json::face_image_data_type::Value::from(entry).into()),
            source_type: value
                .source_type
                .map(|entry| json::face_image_source_type::Value::from(entry).into()),
        }
    }
}

impl TryFrom<wire::FaceImageInfo> for FaceImageInfo {
    type Error = ErrorReason;
    fn try_from(value: wire::FaceImageInfo) -> Result<Self, Self::Error> {
        let expression = value
            .expression
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageExpression::try_from))
            .transpose()?;
        let eye_color = value
            .eye_color
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageEyeColor::try_from))
            .transpose()?;
        let face_image_type = value
            .face_image_type
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageType::try_from))
            .transpose()?;
        let features = value
            .features
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageFeatures::try_from))
            .transpose()?;
        let hair_color = value
            .hair_color
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageHairColor::try_from))
            .transpose()?;
        let image_color_space = value
            .image_color_space
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageColorSpace::try_from))
            .transpose()?;
        let image_data_type = value
            .image_data_type
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageDataType::try_from))
            .transpose()?;
        let source_type = value
            .source_type
            .as_ref()
            .map(|entry| enum_value(entry).and_then(FaceImageSourceType::try_from))
            .transpose()?;
        Ok(Self {
            expression,
            eye_color,
            face_image_type,
            features,
            property_mask: value.property_mask,
            hair_color,
            image_color_space,
            image_data_type,
            source_type,
        })
    }
}

schema_serde!(
    FaceImageInfoCodes,
    json::FaceImageInfoCodes,
    wire::FaceImageInfoCodes
);

impl From<&FaceImageInfoCodes> for json::FaceImageInfoCodes {
    fn from(value: &FaceImageInfoCodes) -> Self {
        Self {
            expression: u32::from(value.expression),
            eye_color: u32::from(value.eye_color),
            face_image_type: u32::from(value.face_image_type),
            features: value.features,
            hair_color: u32::from(value.hair_color),
            image_color_space: u32::from(value.image_color_space),
            image_data_type: u32::from(value.image_data_type),
            source_type: u32::from(value.source_type),
        }
    }
}

impl TryFrom<wire::FaceImageInfoCodes> for FaceImageInfoCodes {
    type Error = ErrorReason;
    fn try_from(value: wire::FaceImageInfoCodes) -> Result<Self, Self::Error> {
        let expression = u16::try_from(value.expression).map_err(|_| ErrorReason::InvalidLength)?;
        let eye_color = u8::try_from(value.eye_color).map_err(|_| ErrorReason::InvalidLength)?;
        let face_image_type =
            u8::try_from(value.face_image_type).map_err(|_| ErrorReason::InvalidLength)?;
        let hair_color = u8::try_from(value.hair_color).map_err(|_| ErrorReason::InvalidLength)?;
        let image_color_space =
            u8::try_from(value.image_color_space).map_err(|_| ErrorReason::InvalidLength)?;
        let image_data_type =
            u8::try_from(value.image_data_type).map_err(|_| ErrorReason::InvalidLength)?;
        let source_type =
            u8::try_from(value.source_type).map_err(|_| ErrorReason::InvalidLength)?;
        Ok(Self {
            expression,
            eye_color,
            face_image_type,
            features: value.features,
            hair_color,
            image_color_space,
            image_data_type,
            source_type,
        })
    }
}

schema_serde!(DataGroupHash, json::DataGroupHash, wire::DataGroupHash);

impl TryFrom<&DataGroupHash> for json::DataGroupHash {
    type Error = ErrorReason;
    fn try_from(value: &DataGroupHash) -> Result<Self, Self::Error> {
        let sod_hash_len =
            u64::try_from(value.sod_hash_len).map_err(|_| ErrorReason::InvalidLength)?;
        let computed_hash_len =
            u64::try_from(value.computed_hash_len).map_err(|_| ErrorReason::InvalidLength)?;
        Ok(Self {
            id: value.id.clone(),
            sod_hash_len,
            computed_hash_len,
            r#match: value.is_match,
        })
    }
}

impl TryFrom<wire::DataGroupHash> for DataGroupHash {
    type Error = ErrorReason;
    fn try_from(value: wire::DataGroupHash) -> Result<Self, Self::Error> {
        let sod_hash_len =
            usize::try_from(value.sod_hash_len).map_err(|_| ErrorReason::InvalidLength)?;
        let computed_hash_len =
            usize::try_from(value.computed_hash_len).map_err(|_| ErrorReason::InvalidLength)?;
        Ok(Self {
            id: value.id.as_str().to_owned(),
            sod_hash_len,
            computed_hash_len,
            is_match: value.r#match,
        })
    }
}
