// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CardCommand, CardErrorReason as R, CardFile, CardStatus, CommandDelivery, ExchangeRecovery,
    FileAddressing, MAX_CARD_FILE_BYTES,
};
use crate::{
    parsing::{ber_tlv::parse_tlv_exact, encoding::encode_frame},
    security::secure_messaging::ExpectedLength,
};
use rmrtd_types::SensitiveBytes;
pub(super) const LARGE_FILE_START: usize = 32_768;
const SFI_OFFSET_LIMIT: usize = 256;
const MAX_ODD_SHORT_PAYLOAD: usize = 253;
/// Reviewable READ BINARY framing. Planning and decoding establish no card,
/// secure-channel, passive-authentication or holder trust by themselves.
pub struct ReadBinaryPlan {
    header: [u8; 4],
    data: SensitiveBytes,
    expected: ExpectedLength,
    payload: usize,
    odd: bool,
}
impl ReadBinaryPlan {
    pub fn new(
        target: CardFile,
        addressing: FileAddressing,
        offset: usize,
        file_length: usize,
        requested: usize,
        maximum_payload: usize,
    ) -> Result<Self, R> {
        if file_length == 0
            || file_length > MAX_CARD_FILE_BYTES
            || offset >= file_length
            || requested == 0
            || maximum_payload == 0
            || maximum_payload > 256
        {
            return Err(R::Bounds);
        }
        let odd = offset >= LARGE_FILE_START;
        let mut payload = requested
            .min(maximum_payload)
            .min(file_length.checked_sub(offset).ok_or(R::Bounds)?);
        if odd {
            payload = payload.min(MAX_ODD_SHORT_PAYLOAD);
        } else {
            payload = payload.min(LARGE_FILE_START.checked_sub(offset).ok_or(R::Bounds)?);
        }
        let value = u32::try_from(offset).map_err(|_| R::Bounds)?.to_be_bytes();
        // ICAO 9303-10 3.6.6 requires minimal unsigned DO54 values.
        let data = if odd {
            let start = value.iter().position(|b| *b != 0).unwrap_or(3);
            encode_frame(&[0x54], &value[start..]).map_err(|_| R::Structure)?
        } else {
            SensitiveBytes::default()
        };
        let header = if odd {
            [0, 0xb1, 0, 0]
        } else if addressing == FileAddressing::ShortIdentifier && offset < SFI_OFFSET_LIMIT {
            [0, 0xb0, 0x80 | target.sfi.ok_or(R::Unsupported)?, value[3]]
        } else {
            [0, 0xb0, value[2], value[3]]
        };
        let expected = payload
            .checked_add(if odd {
                if payload < 128 { 2 } else { 3 }
            } else {
                0
            })
            .ok_or(R::Arithmetic)?;
        Ok(Self {
            header,
            data,
            expected: ExpectedLength::new(u32::try_from(expected).map_err(|_| R::Arithmetic)?)?,
            payload,
            odd,
        })
    }
    pub fn command(&self) -> Result<CardCommand<'_>, R> {
        CardCommand::new(
            self.header,
            &self.data,
            Some(self.expected),
            ExchangeRecovery::ReadOnly,
            CommandDelivery::Single,
        )
    }
    pub fn maximum_payload(&self) -> usize {
        self.payload
    }
    pub fn response_data<'a>(&self, status: CardStatus, raw: &'a [u8]) -> Result<&'a [u8], R> {
        status.check_file()?;
        let bytes = if self.odd {
            let object = parse_tlv_exact(raw).map_err(|_| R::Structure)?;
            if object.tag != 0x53 {
                return Err(R::Structure);
            }
            object.value
        } else {
            raw
        };
        if bytes.len() > self.payload {
            return Err(R::Bounds);
        }
        Ok(bytes)
    }
}
impl zeroize::ZeroizeOnDrop for ReadBinaryPlan {}
