// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "models/define_face_image_info.rs"]
pub mod face_image_info;
#[path = "models/define_face_record.rs"]
pub mod face_record;
#[path = "models/define_finger_record.rs"]
pub mod finger_record;
#[path = "models/define_image_info.rs"]
pub mod image_info;
#[path = "models/inspect_image.rs"]
pub mod image_inspection;
#[path = "models/define_iris_record.rs"]
pub mod iris_record;
#[path = "models/define_iso39794_common.rs"]
pub mod iso39794_common;
#[path = "models/define_iso39794_face.rs"]
pub mod iso39794_face;
#[path = "models/define_iso39794_finger.rs"]
pub mod iso39794_finger;
#[path = "models/define_iso39794_iris.rs"]
pub mod iso39794_iris;

pub use face_image_info::{
    FaceImageColorSpace, FaceImageDataType, FaceImageExpression, FaceImageEyeColor,
    FaceImageFeatures, FaceImageHairColor, FaceImageInfo, FaceImageInfoCodes, FaceImageSourceType,
    FaceImageType,
};
pub use image_info::{ImageMimeType, ImageType, JPEG_MIME_TYPE, JPEG2000_MIME_TYPE, WSQ_MIME_TYPE};

use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
pub enum ParsedClaimValue {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
}

pub type PassportClaims = BTreeMap<u16, ParsedClaimValue>;

impl std::fmt::Debug for ParsedClaimValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ParsedClaimValue([REDACTED])")
    }
}

#[path = "models/define_encoded_image.rs"]
mod encoded_image;
pub use encoded_image::{EncodedImage, ImageDimensions, ImageError, ImageErrorReason};
