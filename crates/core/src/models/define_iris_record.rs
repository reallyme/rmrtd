// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! First-edition IIR metadata and protected received evidence.
#![forbid(unsafe_code)]
#[path = "iris_record/define_codes.rs"]
mod codes;
#[path = "iris_record/parse_header.rs"]
mod header;
#[path = "iris_record/parse_image.rs"]
mod image;
#[path = "iris_record/parse_record.rs"]
mod record;
#[path = "iris_record/parse_subtype.rs"]
mod subtype;
pub use codes::{
    IrisCoordinates, IrisFormat, IrisOrientation, IrisQuality, IrisRotation, IrisScan,
    IrisUncertainty,
};
pub use header::IrisHeaderView;
pub use image::{IrisImageInput, IrisImageView};
pub use record::{IrisRecord, IrisRecordView};
pub use subtype::{IrisSubtypeInput, IrisSubtypeView};
pub const IRIS_HEADER_BYTES: usize = 45;
pub const IRIS_SUBTYPE_BYTES: usize = 3;
pub const IRIS_IMAGE_HEADER_BYTES: usize = 11;
pub const MAX_IRIS_RECORD_BYTES: usize = crate::dg::biometric::MAX_BIOMETRIC_BLOCK_BYTES;
/// Local resource limits, independent of the wire format's unsigned counters.
pub const MAX_IRIS_IMAGES: usize = 1024;
pub const MAX_IRIS_DIMENSION: u16 = 8192;
pub const MAX_IRIS_PIXELS: usize = 16 * 1024 * 1024;
