// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CardErrorReason as R, FragmentCache, MAX_CARD_FILE_BYTES};
use rmrtd_types::passport::DataGroupId;
const CVCA_FILE_BYTES: usize = 36;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardScope {
    MasterFile,
    Emrtd,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileExtent {
    Tlv { expected_tag: Option<u32> },
    Fixed { length: usize },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAddressing {
    FileIdentifier,
    ShortIdentifier,
}
/// Public namespace information, not a record of which files a holder exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardFile {
    pub(super) scope: CardScope,
    pub(super) fid: u16,
    pub(super) sfi: Option<u8>,
    pub(super) extent: FileExtent,
}
impl CardFile {
    pub fn new(scope: CardScope, fid: u16, sfi: Option<u8>, extent: FileExtent) -> Result<Self, R> {
        if matches!(fid, 0 | 0xffff | 0x3f00 | 0x3fff)
            || sfi.is_some_and(|v| !(1..=30).contains(&v))
        {
            return Err(R::Bounds);
        }
        if let FileExtent::Fixed { length } = extent
            && (length == 0 || length > MAX_CARD_FILE_BYTES)
        {
            return Err(R::Limits);
        }
        Ok(Self {
            scope,
            fid,
            sfi,
            extent,
        })
    }
    pub fn data_group(group: DataGroupId) -> Result<Self, R> {
        let fid = group.file_id_tag().ok_or(R::Bounds)?;
        Self::new(
            CardScope::Emrtd,
            u16::from_be_bytes(fid),
            group.short_file_id(),
            FileExtent::Tlv {
                expected_tag: Some(u32::from(group.tag())),
            },
        )
    }
    pub fn cvca(fid: u16, sfi: Option<u8>) -> Result<Self, R> {
        Self::new(
            CardScope::Emrtd,
            fid,
            sfi,
            FileExtent::Fixed {
                length: CVCA_FILE_BYTES,
            },
        )
    }
    pub fn file_identifier(self) -> u16 {
        self.fid
    }
    pub fn scope(self) -> CardScope {
        self.scope
    }
}
pub(super) struct FileState {
    pub(super) target: CardFile,
    pub(super) cache: FragmentCache,
    pub(super) addressing: FileAddressing,
    pub(super) selected: bool,
}
