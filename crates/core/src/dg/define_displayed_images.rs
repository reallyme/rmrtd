// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "displayed_images/parse_container.rs"]
mod container;
#[path = "displayed_images/parse_image.rs"]
mod image;
pub use container::DisplayedImages;
pub use image::{DisplayedImage, DisplayedImageKind};
pub const MAX_DISPLAYED_GROUP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DISPLAYED_IMAGE_BYTES: usize = 1024 * 1024;
pub const MAX_AGGREGATE_IMAGE_BYTES: usize = 3 * 1024 * 1024;
const COUNT_TAG: u32 = 0x02;
const MIN_IMAGE_COUNT: u8 = 1;
const MAX_IMAGE_COUNT: u8 = 9;
