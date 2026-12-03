// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::read_binary::{LARGE_FILE_START, ReadWindow};
use super::{
    CardCommand, CardConnection, CardControl, CardError, CardErrorReason as R, CardFile, CardScope,
    CardStage, CardTransport, CommandDelivery, ExchangeRecovery, FileAddressing, FileExtent,
    FileState, FragmentCache, MAX_CARD_FILE_BYTES,
};
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};
use crate::parsing::ber_tlv::{decode_definite_length_prefix, decode_tag_prefix};
use zeroize::Zeroizing;
const EMRTD_AID: [u8; 7] = [0xa0, 0, 0, 2, 0x47, 0x10, 1];
const INITIAL_HEADER_BYTES: usize = 8;
const MAX_HEADER_BYTES: usize = 9;
impl<T: CardTransport> CardConnection<T> {
    /// Explicitly terminate the local channel before issuing a plain SELECT MF.
    /// A plain command also ends chip SM (ICAO 9303-11 9.8.3). Never use this as
    /// automatic recovery from an authentication or capability failure.
    pub fn reset_to_master(&mut self, control: &mut dyn CardControl) -> Result<(), CardError> {
        self.owner = None;
        self.file = None;
        self.scope = None;
        self.select([0, 0xa4, 0, 0x0c], &[], control)?;
        self.scope = Some(CardScope::MasterFile);
        Ok(())
    }
    pub fn select_emrtd(&mut self, control: &mut dyn CardControl) -> Result<(), CardError> {
        self.file = None;
        self.scope = None;
        self.select([0, 0xa4, 4, 0x0c], &EMRTD_AID, control)?;
        self.scope = Some(CardScope::Emrtd);
        Ok(())
    }
    pub(super) fn select(
        &mut self,
        header: [u8; 4],
        data: &[u8],
        control: &mut dyn CardControl,
    ) -> Result<(), CardError> {
        let result = (|| {
            // ICAO 9303-10 3.6.1/3.6.2: SELECT requests no response data.
            let command = CardCommand::new(
                header,
                data,
                None,
                ExchangeRecovery::Never,
                CommandDelivery::Single,
            )
            .map_err(|r| CardStage::Select.failure(r))?;
            let response = self.run(&command, CardStage::Select, control)?;
            if !response.status().is_success() {
                return Err(CardStage::Select.failure(R::Denied(response.status().word())));
            }
            if !response.data().is_empty() {
                return Err(CardStage::Select.failure(R::Structure));
            }
            Ok(())
        })();
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    pub fn open_file(
        &mut self,
        target: CardFile,
        maximum: usize,
        addressing: FileAddressing,
        control: &mut dyn CardControl,
    ) -> Result<usize, CardError> {
        self.file = None;
        let budget = self
            .endpoint
            .start_operation()
            .map_err(|r| CardStage::Read.failure(r))?;
        let result = self.open_file_inner(target, maximum, addressing, control);
        self.endpoint.end_operation(budget);
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    fn open_file_inner(
        &mut self,
        target: CardFile,
        maximum: usize,
        addressing: FileAddressing,
        control: &mut dyn CardControl,
    ) -> Result<usize, CardError> {
        self.require_ready()
            .map_err(|r| CardStage::Read.failure(r))?;
        if self.scope != Some(target.scope) {
            return Err(CardStage::Read.failure(R::State));
        }
        if maximum == 0 || maximum > MAX_CARD_FILE_BYTES {
            return Err(CardStage::Read.failure(R::Limits));
        }
        if addressing == FileAddressing::ShortIdentifier && target.sfi.is_none() {
            return Err(CardStage::Read.failure(R::Unsupported));
        }
        let mut selected = false;
        if addressing == FileAddressing::FileIdentifier {
            self.select([0, 0xa4, 2, 0x0c], &target.fid.to_be_bytes(), control)?;
            selected = true;
        }
        let initial = match target.extent {
            FileExtent::Fixed { length } => length.min(INITIAL_HEADER_BYTES),
            FileExtent::Tlv { .. } => INITIAL_HEADER_BYTES.min(maximum),
        };
        let mut prefix = Zeroizing::new(Vec::new());
        prefix
            .try_reserve_exact(MAX_HEADER_BYTES)
            .map_err(|_| CardStage::Read.failure(R::Allocation))?;
        let length = loop {
            let want = if prefix.is_empty() { initial } else { 1 };
            if prefix
                .len()
                .checked_add(want)
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?
                > maximum
            {
                return Err(CardStage::Read.failure(R::Bounds));
            }
            let block = self.read_block(
                ReadWindow {
                    target,
                    addressing,
                    offset: prefix.len(),
                    wanted: want,
                    large: false,
                    selected,
                },
                control,
            )?;
            selected = true;
            if block.0.is_empty() {
                return Err(CardStage::Read.failure(R::Truncated));
            }
            let combined = prefix
                .len()
                .checked_add(block.0.len())
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?;
            if combined > MAX_HEADER_BYTES {
                return Err(CardStage::Read.failure(R::Structure));
            }
            prefix.extend_from_slice(&block.0);
            let extent = match target.extent {
                FileExtent::Fixed { length } => Some(length),
                FileExtent::Tlv { expected_tag } => {
                    header_length(&prefix, expected_tag).map_err(|r| CardStage::Read.failure(r))?
                }
            };
            if let Some(length) = extent {
                if length > maximum || prefix.len() > length {
                    return Err(CardStage::Read.failure(R::Bounds));
                }
                if block.1 && prefix.len() != length {
                    return Err(CardStage::Read.failure(R::Truncated));
                }
                break length;
            }
            if block.1 || prefix.len() >= MAX_HEADER_BYTES {
                return Err(CardStage::Read.failure(R::Truncated));
            }
        };
        let mut cache = FragmentCache::new(length).map_err(|r| CardStage::Read.failure(r))?;
        cache
            .insert(0, &prefix)
            .map_err(|r| CardStage::Read.failure(r))?;
        self.file = Some(FileState {
            target,
            cache,
            addressing,
            selected,
        });
        Ok(length)
    }
    pub fn file_length(&self) -> Result<usize, R> {
        self.require_ready()?;
        Ok(self.file.as_ref().ok_or(R::State)?.cache.len())
    }
    pub fn read_file(
        &mut self,
        offset: usize,
        output: &mut [u8],
        control: &mut dyn CardControl,
    ) -> Result<usize, CardError> {
        let budget = self
            .endpoint
            .start_operation()
            .map_err(|r| CardStage::Read.failure(r))?;
        let result = self.read_file_inner(offset, output, control);
        self.endpoint.end_operation(budget);
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    fn read_file_inner(
        &mut self,
        offset: usize,
        output: &mut [u8],
        control: &mut dyn CardControl,
    ) -> Result<usize, CardError> {
        self.require_ready()
            .map_err(|r| CardStage::Read.failure(r))?;
        control
            .check()
            .map_err(|r| CardStage::Read.failure(r.into()))?;
        let state = self
            .file
            .as_ref()
            .ok_or_else(|| CardStage::Read.failure(R::State))?;
        let available = state
            .cache
            .len()
            .checked_sub(offset)
            .ok_or_else(|| CardStage::Read.failure(R::Bounds))?;
        let length = available.min(output.len()).min(super::MAX_CARD_READ_BYTES);
        let mut exchanges = 0usize;
        loop {
            let state = self
                .file
                .as_ref()
                .ok_or_else(|| CardStage::Read.failure(R::State))?;
            let Some(missing) = state
                .cache
                .missing(offset, length)
                .map_err(|r| CardStage::Read.failure(r))?
            else {
                break;
            };
            exchanges = exchanges
                .checked_add(1)
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?;
            if exchanges > self.endpoint.capabilities.exchanges {
                return Err(CardStage::Read.failure(R::Budget));
            }
            let total = state.cache.len();
            let target = state.target;
            let addressing = state.addressing;
            let selected = state.selected;
            let block = self.read_block(
                ReadWindow {
                    target,
                    addressing,
                    offset: missing.offset(),
                    wanted: missing.length(),
                    large: total
                        > LARGE_FILE_START
                            .checked_sub(1)
                            .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?,
                    selected,
                },
                control,
            )?;
            if block.0.is_empty() {
                return Err(CardStage::Read.failure(R::NoProgress));
            }
            let end = missing
                .offset()
                .checked_add(block.0.len())
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?;
            if block.1 && end != total {
                return Err(CardStage::Read.failure(R::Truncated));
            }
            let state = self
                .file
                .as_mut()
                .ok_or_else(|| CardStage::Read.failure(R::State))?;
            state
                .cache
                .insert(missing.offset(), &block.0)
                .map_err(|r| CardStage::Read.failure(r))?;
            state.selected = true;
        }
        let state = self
            .file
            .as_ref()
            .ok_or_else(|| CardStage::Read.failure(R::State))?;
        control
            .check()
            .map_err(|r| CardStage::Read.failure(r.into()))?;
        output
            .get_mut(..length)
            .ok_or_else(|| CardStage::Read.failure(R::Bounds))?
            .copy_from_slice(
                state
                    .cache
                    .get(offset, length)
                    .map_err(|r| CardStage::Read.failure(r))?,
            );
        Ok(length)
    }
}
fn header_length(prefix: &[u8], expected: Option<u32>) -> Result<Option<usize>, R> {
    let (tag, width) = match decode_tag_prefix(prefix) {
        Ok(v) => v,
        Err(DataGroupValidationError::BerTlv(BerTlvErrorReason::TruncatedTag)) => return Ok(None),
        Err(_) => return Err(R::Structure),
    };
    if expected.is_some_and(|v| v != tag) {
        return Err(R::Structure);
    }
    let (length, length_width) =
        match decode_definite_length_prefix(prefix.get(width..).ok_or(R::Structure)?) {
            Ok(v) => v,
            Err(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::MissingLength | BerTlvErrorReason::TruncatedLength,
            )) => return Ok(None),
            Err(_) => return Err(R::Structure),
        };
    Ok(Some(
        width
            .checked_add(length_width)
            .and_then(|v| v.checked_add(length))
            .ok_or(R::Arithmetic)?,
    ))
}
