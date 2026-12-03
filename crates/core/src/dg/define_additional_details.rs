// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "additional_details/parse_dates.rs"]
mod dates;
#[path = "additional_details/encode.rs"]
mod encoding;
#[path = "additional_details/parse_names.rs"]
mod names;
#[path = "additional_details/parse_record.rs"]
mod record;
#[path = "additional_details/define_tags.rs"]
mod tags;
#[path = "additional_details/parse_text.rs"]
mod text;
pub use dates::{DateCompleteness, DateEncoding, DetailDate, PersonalizationTimestamp};
pub use record::{AdditionalDetails, UnverifiedImage};
pub use tags::{DetailFamily, DetailTag};

const TAG_LIST_TAG: u32 = 0x5c;
const NAMES_CONTAINER_TAG: u32 = 0xa0;
const NAME_COUNT_TAG: u32 = 0x02;
const MIN_NAME_FRAME_BYTES: usize = 3;
