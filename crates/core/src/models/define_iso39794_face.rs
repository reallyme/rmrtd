// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISO/IEC 39794-5:2019 tagged face metadata and protected received evidence.
//! ISO/IEC schema terms: `crates/core/ISO39794-FACE-SCHEMA-NOTICE.txt`.
#![forbid(unsafe_code)]
#[path = "iso39794_face/define_codes.rs"]
mod codes;
#[path = "iso39794_face/parse_data.rs"]
mod data;
#[path = "iso39794_face/parse_image.rs"]
mod image;
#[path = "iso39794_face/parse.rs"]
mod parse;
#[path = "iso39794_face/parse_record.rs"]
mod record;
#[path = "iso39794_face/parse_schema.rs"]
mod schema;
#[path = "iso39794_face/validate.rs"]
mod validate;
pub use codes::{FaceEnumDomain, FaceEnumEncoding, FaceEnumSelection, FaceEnumerationView};
pub use data::{FaceAlternative, FaceField, FaceIntegerView, FaceNode, FaceValue};
pub use image::{ModernFaceImageFormat, ModernFaceImageView};
pub use record::{FaceBlock, FaceBlockView, FaceProfile};
pub use schema::{FaceBlockKind, FaceFieldName};
pub const MAX_MODERN_FACE_BYTES: usize = crate::dg::biometric::MAX_BIOMETRIC_BLOCK_BYTES;
pub const MAX_MODERN_FACE_IMAGE_BYTES: usize = crate::memory::MAX_FACE_LEN;
pub const MAX_MODERN_FACE_REPRESENTATIONS: usize = 16;
pub const MAX_MODERN_FACE_LIST: usize = 128;
pub const MAX_MODERN_FACE_NODES: usize = 2048;
pub const MAX_MODERN_FACE_INTEGER_BYTES: usize = 128;
pub const MAX_MODERN_FACE_DEPTH: usize = 32;
pub(crate) use record::copy as copy_evidence;
const MAX_MODERN_FACE_WIRE_CHILDREN: usize = 256;
