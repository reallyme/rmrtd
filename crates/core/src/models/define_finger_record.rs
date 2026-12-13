// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! First-edition FIR records: received metadata and encoded evidence, not matching.
#![forbid(unsafe_code)]
#[path = "finger_record/define_codes.rs"]
mod codes;
#[path = "finger_record/parse_header.rs"]
mod header;
#[path = "finger_record/parse_image.rs"]
mod image;
#[path = "finger_record/parse_record.rs"]
mod record;
pub use codes::{
    FingerCompression, FingerImpression, FingerPositionCode, FingerQuality, ScaleUnits,
};
pub use header::FingerHeaderView;
pub use image::{FingerImage, FingerImageView};
pub use record::{FingerRecord, FingerRecordView};
pub const FINGER_IDENTIFIER: [u8; 4] = *b"FIR\0";
pub const FINGER_VERSION: [u8; 4] = *b"010\0";
pub const FINGER_HEADER_BYTES: usize = 32;
pub const FINGER_IMAGE_HEADER_BYTES: usize = 14;
pub const MAX_FINGER_RECORD_BYTES: usize = crate::dg::biometric::MAX_BIOMETRIC_BLOCK_BYTES;
pub const MAX_FINGER_DIMENSION: u16 = 8192;
pub const MAX_FINGER_PIXELS: usize = 16 * 1024 * 1024;
