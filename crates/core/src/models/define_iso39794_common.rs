// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISO/IEC 39794-1 common received metadata, without authentication assertions.
//! Schema attribution and terms: `crates/core/ISO39794-SCHEMA-NOTICE.txt`.
#![forbid(unsafe_code)]
#[path = "iso39794_common/validate_calendar.rs"]
mod calendar;
#[path = "iso39794_common/parse_choice.rs"]
mod choice;
#[path = "iso39794_common/parse_pad.rs"]
mod pad;
#[path = "iso39794_common/parse_record.rs"]
pub(super) mod record;
#[path = "iso39794_common/parse_values.rs"]
mod values;
#[path = "iso39794_common/encode_wire.rs"]
pub(super) mod wire;
pub use calendar::DateTimeView;
pub use choice::{
    ChoiceDomain, ChoiceSelection, ChoiceView, CommonCode, ReportedCaptureContext,
    ReportedCriteria, ReportedPadDecision, ReportedSupervision,
};
pub use pad::PadMetadataView;
pub use record::{
    BlockKind, ChoiceEncoding, CommonBlock, CommonBlockView, CommonData, CommonProfile,
};
pub use values::{ExtendedDataView, RegistryId, ScoreOrError, ScoredView, VersionView};
pub use wire::UnknownField;
pub const MAX_COMMON_BYTES: usize = 65536;
pub const MAX_COMMON_ITEMS: usize = 32;
pub const MAX_COMMON_TOTAL_ITEMS: usize = 128;
pub const MAX_COMMON_OCTET_BYTES: usize = 16384;
pub const MAX_COMMON_FIELD_BYTES: usize = 4096;
pub const MAX_COMMON_DEPTH: usize = 12;
