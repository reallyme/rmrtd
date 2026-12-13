// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::exchange::copy;
pub(super) use super::read_plan::LARGE_FILE_START;
use super::{
    CardConnection, CardControl, CardError, CardErrorReason as R, CardFile, CardStage,
    CardTransport, FileAddressing,
};
use crate::security::secure_messaging::SecureMessagingSuite;
use rmrtd_types::SensitiveBytes;
const SHORT_OFFSET_BYTES: usize = 256;
const SHORT_PROTECTED_READ_BYTES: usize = 220;
const MAX_SHORT_ODD_PAYLOAD_BYTES: usize = 253;
pub(super) struct ReadWindow {
    pub target: CardFile,
    pub addressing: FileAddressing,
    pub offset: usize,
    pub wanted: usize,
    pub large: bool,
    pub selected: bool,
}
impl<T: CardTransport> CardConnection<T> {
    pub(super) fn read_block(
        &mut self,
        window: ReadWindow,
        control: &mut dyn CardControl,
    ) -> Result<(SensitiveBytes, bool), CardError> {
        let ReadWindow {
            target,
            addressing,
            offset,
            wanted,
            large,
            selected,
        } = window;
        if !selected
            && !(addressing == FileAddressing::ShortIdentifier && offset < SHORT_OFFSET_BYTES)
        {
            self.select([0, 0xa4, 2, 0x0c], &target.fid.to_be_bytes(), control)?;
        }
        let odd = offset >= LARGE_FILE_START;
        if odd && !large {
            return Err(CardStage::Read.failure(R::State));
        }
        let cap = self.maximum_read(odd)?;
        let file_length = if large {
            super::MAX_CARD_FILE_BYTES
        } else {
            LARGE_FILE_START
        };
        let plan = super::ReadBinaryPlan::new(target, addressing, offset, file_length, wanted, cap)
            .map_err(|r| CardStage::Read.failure(r))?;
        let command = plan.command().map_err(|r| CardStage::Read.failure(r))?;
        let response = self.run(&command, CardStage::Read, control)?;
        let bytes = copy(
            plan.response_data(response.status(), response.data())
                .map_err(|r| CardStage::Read.failure(r))?,
        )
        .map_err(|r| CardStage::Read.failure(r))?;
        Ok((bytes, response.status().is_eof()))
    }
    fn maximum_read(&mut self, odd: bool) -> Result<usize, CardError> {
        let capacity = self.endpoint.capabilities.response_bytes;
        let maximum = if odd {
            MAX_SHORT_ODD_PAYLOAD_BYTES
        } else {
            usize::try_from(super::SHORT_EXPECTED_BYTES)
                .map_err(|_| CardStage::Read.failure(R::Arithmetic))?
        };
        let Some(owner) = self.owner.as_mut() else {
            return Ok(maximum.min(
                capacity
                    .checked_sub(super::STATUS_BYTES)
                    .ok_or_else(|| CardStage::Read.failure(R::Bounds))?,
            ));
        };
        let block = if owner
            .channel()
            .suite()
            .map_err(|r| CardStage::Read.failure(r.into()))?
            == SecureMessagingSuite::TripleDes
        {
            8usize
        } else {
            16usize
        };
        // ICAO 9303-11 9.8.4: account for padding, encrypted-object framing,
        // authenticated DO99/DO8E and outer status before requesting payload.
        for payload in (1..=maximum.min(SHORT_PROTECTED_READ_BYTES)).rev() {
            let plain = payload
                .checked_add(if odd {
                    if payload < 128 { 2 } else { 3 }
                } else {
                    0
                })
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?;
            let encrypted = plain
                .checked_div(block)
                .and_then(|v| v.checked_add(1))
                .and_then(|v| v.checked_mul(block))
                .and_then(|v| v.checked_add(usize::from(!odd)))
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?;
            let length_bytes = if encrypted < 128 {
                1usize
            } else if encrypted <= 255 {
                2
            } else {
                3
            };
            let total = encrypted
                .checked_add(length_bytes)
                .and_then(|v| v.checked_add(17))
                .ok_or_else(|| CardStage::Read.failure(R::Arithmetic))?;
            if total <= capacity {
                return Ok(payload);
            }
        }
        Err(CardStage::Read.failure(R::Bounds))
    }
}
