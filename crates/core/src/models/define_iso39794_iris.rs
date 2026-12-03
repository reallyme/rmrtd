// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISO/IEC 39794-6:2021 tagged iris metadata and protected evidence.
//! Schema attribution: `crates/core/ISO39794-IRIS-SCHEMA-NOTICE.txt`.
#![forbid(unsafe_code)]
#[path = "iso39794_iris/define_codes.rs"]
mod codes;
#[path = "iso39794_iris/parse_data.rs"]
mod data;
#[path = "iso39794_iris/parse_image.rs"]
mod image;
#[path = "iso39794_iris/parse.rs"]
mod parse;
#[path = "iso39794_iris/parse_record.rs"]
mod record;
#[path = "iso39794_iris/parse_schema.rs"]
mod schema;
pub use codes::{IrisCodeDomain, IrisCodeSelection, IrisCodeView, IrisRangingError};
pub use data::{IrisField, IrisFieldName, IrisNode, IrisRangeValue, IrisValue};
pub use image::{ModernIrisImageFormat, ModernIrisImageView};
pub use record::{IrisBlock, IrisBlockView};
pub use schema::IrisBlockKind;
pub const MAX_MODERN_IRIS_BYTES: usize = crate::dg::biometric::MAX_BIOMETRIC_BLOCK_BYTES;
pub const MAX_MODERN_IRIS_IMAGE_BYTES: usize = 131072;
pub const MAX_MODERN_IRIS_REPRESENTATIONS: usize = 16;
pub const MAX_MODERN_IRIS_LIST: usize = 128;
pub const MAX_MODERN_IRIS_NODES: usize = 256;
pub const MAX_MODERN_IRIS_DEPTH: usize = 32;
const MAX_MODERN_IRIS_WIRE_CHILDREN: usize = 256;
const MIN_MODERN_IRIS_YEAR: u16 = 2021;
