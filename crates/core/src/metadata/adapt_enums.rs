// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::ErrorReason;
use crate::models::{
    FaceImageColorSpace, FaceImageDataType, FaceImageExpression, FaceImageEyeColor,
    FaceImageFeatures, FaceImageHairColor, FaceImageSourceType, FaceImageType, ImageMimeType,
    ImageType,
};
use rmrtd_proto::{metadata as wire, metadata_json as json};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! schema_enum {
    ($domain:ty, $input:ty, $projection:ty, {$($variant:ident),+ $(,)?}, {$($rejected:ident),* $(,)?}) => {
        impl From<$domain> for $projection {
            fn from(value: $domain) -> Self {
                match value { $(<$domain>::$variant => Self::$variant,)+ }
            }
        }
        impl TryFrom<$input> for $domain {
            type Error = ErrorReason;
            fn try_from(value: $input) -> Result<Self, Self::Error> {
                match value { $(<$input>::$variant => Ok(Self::$variant),)+
                    $(<$input>::$rejected => Err(ErrorReason::UnsupportedOperation),)*
                }
            }
        }
        impl Serialize for $domain {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                <$projection>::from(*self).serialize(serializer).map_err(|_| serde::ser::Error::custom(ErrorReason::EncodeFailed))
            }
        }
        impl<'de> Deserialize<'de> for $domain {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::try_from(<$input>::deserialize(deserializer).map_err(|_| serde::de::Error::custom(ErrorReason::DecodeFailed))?).map_err(serde::de::Error::custom)
            }
        }
    };
}

schema_enum!(FaceImageExpression, wire::face_image_expression::Value, json::face_image_expression::Value, {Unspecified, Neutral, SmileClosed, SmileOpen, RaisedEyebrows, EyesLookingAway, Squinting, Frowning}, {});

schema_enum!(FaceImageEyeColor, wire::face_image_eye_color::Value, json::face_image_eye_color::Value, {Unspecified, Black, Blue, Brown, Gray, Green, MultiColored, Pink, Unknown}, {});

schema_enum!(FaceImageType, wire::face_image_type::Value, json::face_image_type::Value, {Basic, FullFrontal, TokenFrontal}, {});

schema_enum!(FaceImageFeatures, wire::face_image_features::Value, json::face_image_features::Value, {FeaturesAreSpecified, Glasses, Moustache, Beard, TeethVisible, Blink, MouthOpen, LeftEyePatch, RightEyePatch, DarkGlasses, DistortingMedicalCondition}, {Unspecified});

schema_enum!(FaceImageHairColor, wire::face_image_hair_color::Value, json::face_image_hair_color::Value, {Unspecified, Bald, Black, Blonde, Brown, Gray, White, Red, Green, Blue, Unknown}, {});

schema_enum!(FaceImageColorSpace, wire::face_image_color_space::Value, json::face_image_color_space::Value, {Unspecified, Rgb24, Yuv422, Gray8, Other}, {});

schema_enum!(FaceImageDataType, wire::face_image_data_type::Value, json::face_image_data_type::Value, {Jpeg, Jpeg2000}, {});

schema_enum!(FaceImageSourceType, wire::face_image_source_type::Value, json::face_image_source_type::Value, {Unspecified, StaticPhotoUnknownSource, StaticPhotoDigitalCam, StaticPhotoScanner, VideoFrameUnknownSource, VideoFrameAnalogCam, VideoFrameDigitalCam, Unknown}, {});

schema_enum!(ImageType, wire::image_type::Value, json::image_type::Value, {Unknown, Portrait, SignatureOrMark, Finger, Iris}, {});

schema_enum!(ImageMimeType, wire::image_mime_type::Value, json::image_mime_type::Value, {Jpeg, Jpeg2000, Wsq}, {});
