// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "face_record/encode_record.rs"]
mod codec;
#[path = "face_record/define_codes.rs"]
mod codes;
#[path = "face_record/read_cursor.rs"]
mod cursor;
#[path = "face_record/define_framing.rs"]
mod framing;
#[path = "face_record/parse_header.rs"]
mod header;
#[path = "face_record/parse_image.rs"]
mod image;
#[path = "face_record/parse_landmark.rs"]
mod landmark;
#[path = "face_record/parse_record.rs"]
mod record;
pub use codec::FaceRecordCodec;
pub use codes::{ColourSpaceCode, ExpressionCode, FaceProperties, FaceSex, SourceTypeCode};
pub use framing::FaceRecordLengthStatus;
pub use header::{FaceImageHeader, FaceImageHeaderView, FacePose};
pub use image::{FaceImage, FaceImageView};
pub use landmark::{Landmark, LandmarkKind, LandmarkView};
pub use record::{FaceRecord, FaceRecordView};
pub const MAX_FACE_RECORD_BYTES: usize = crate::dg::biometric::MAX_BIOMETRIC_BLOCK_BYTES;
/// Local encoded-image byte limit.
pub const MAX_FACE_IMAGE_BYTES: usize = crate::memory::MAX_FACE_LEN;
/// Local record image-count limit.
pub const MAX_FACE_IMAGES: u16 = 16;
/// Local landmark-count limit per image.
pub const MAX_FACE_LANDMARKS: u16 = 1024;
pub const MAX_FACE_DIMENSION: u16 = 8192;
pub const MAX_FACE_PIXELS: u64 = 16 * 1024 * 1024;
pub const MIN_FACE_IMAGE_BYTES: usize = 12;
const MIN_FACE_RECORD_BYTES: usize = 58;
const RECORD_HEADER_BYTES: usize = 14;
const IMAGE_LENGTH_BYTES: usize = 4;
const FACIAL_BLOCK_BYTES: usize = 20;
const IMAGE_INFO_BYTES: usize = 12;
const LANDMARK_BYTES: usize = 8;
const ATTRIBUTES_BYTES: usize = 26;
pub const FACE_FORMAT_IDENTIFIER: [u8; 4] = *b"FAC\0";
pub const FACE_FORMAT_VERSION: [u8; 4] = *b"010\0";
