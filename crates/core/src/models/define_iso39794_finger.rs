// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISO/IEC 39794-4:2019/Amd.1 fingerprint metadata and protected evidence.
//! Schema attribution: `crates/core/ISO39794-FINGER-SCHEMA-NOTICE.txt`.
#![forbid(unsafe_code)]
#[path = "iso39794_finger/define_codes.rs"]
mod codes;
#[path = "iso39794_finger/parse_data.rs"]
mod data;
#[path = "iso39794_finger/parse_image.rs"]
mod image;
#[path = "iso39794_finger/parse.rs"]
mod parse;
#[path = "iso39794_finger/parse_record.rs"]
mod record;
#[path = "iso39794_finger/parse_schema.rs"]
mod schema;
pub use codes::{FingerCodeDomain, FingerCodeSelection, FingerCodeView, FingerSamplingUnits};
pub use data::{FingerField, FingerFieldName, FingerNode, FingerValue};
pub use image::{ModernFingerImageFormat, ModernFingerImageView};
pub use record::{FingerBlock, FingerBlockView};
pub use schema::FingerBlockKind;
pub const MAX_MODERN_FINGER_BYTES: usize = crate::dg::biometric::MAX_BIOMETRIC_BLOCK_BYTES;
pub const MAX_MODERN_FINGER_IMAGE_BYTES: usize = 131072;
pub const MAX_MODERN_FINGER_REPRESENTATIONS: usize = 16;
pub const MAX_MODERN_FINGER_LIST: usize = 128;
pub const MAX_MODERN_FINGER_NODES: usize = 2048;
pub const MAX_MODERN_FINGER_DEPTH: usize = 32;
const MAX_MODERN_FINGER_WIRE_CHILDREN: usize = 256;
