// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LdsErrorReason {
    #[error("invalid LDS1 file identifier")]
    InvalidFileIdentifier,
    #[error("invalid LDS1 short file identifier")]
    InvalidShortFileIdentifier,
    #[error("invalid data group number")]
    InvalidDataGroupNumber,
    #[error("invalid version field length")]
    VersionLength,
    #[error("version must contain ASCII decimal digits")]
    VersionDigit,
    #[error("LDS version component is outside 01 through 99")]
    VersionRange,
    #[error("COM and signed SOD versions disagree")]
    VersionMismatch,
    #[error("empty data group inventory")]
    EmptyInventory,
    #[error("data group inventory exceeds sixteen entries")]
    InventoryTooLarge,
    #[error("tag is not a data group")]
    NotDataGroup,
    #[error("duplicate data group")]
    DuplicateDataGroup,
    #[error("trailing COM field")]
    TrailingField,
    #[error("COM and SOD inventories disagree")]
    InventoryMismatch,
    #[error("provided data group absent from inventory")]
    UnlistedDataGroup,
    #[error("complete evidence omits inventoried data groups")]
    IncompleteEvidence,
    #[error("LDS arithmetic overflow")]
    ArithmeticOverflow,
}
