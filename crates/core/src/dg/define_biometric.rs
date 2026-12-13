// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "biometric/encode.rs"]
mod encoding;
#[path = "biometric/select_format.rs"]
mod format;
#[path = "biometric/parse_header.rs"]
mod header;
#[path = "biometric/parse_header_dates.rs"]
mod header_dates;
#[path = "biometric/create_owned.rs"]
mod owned;
#[path = "biometric/parse_template.rs"]
mod template;
#[path = "biometric/parse_views.rs"]
mod views;
pub use format::{
    BiometricEncoding, BiometricFormat, BiometricKind, BiometricSubtype, FingerPosition, Side,
};
pub use header::{HeaderTag, StandardBiometricHeaderView};
pub use owned::{BiometricDataGroup, BiometricGroup, BiometricTemplate};
pub use template::{
    BiometricDataBlockDecoder, BiometricDataBlockEncoder, BiometricTemplateView,
    DecodedBiometricBlock,
};
pub use views::{BiometricDataGroupView, BiometricGroupView};
pub const MAX_BIOMETRIC_CONTAINER_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BIOMETRIC_BLOCK_BYTES: usize = 1024 * 1024;
pub const MAX_AGGREGATE_BIOMETRIC_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_ISSUER_DATA_BYTES: usize = 4096;
pub const MAX_FACE_TEMPLATES: u8 = 9;
pub const MAX_BIOMETRIC_TEMPLATES: u8 = u8::MAX;
const GROUP_TAG: u32 = 0x7f61;
const TEMPLATE_TAG: u32 = 0x7f60;
const HEADER_TAG: u32 = 0xa1;
const COUNT_TAG: u32 = 2;
const ISSUER_DATA_TAG: u32 = 0x53;
