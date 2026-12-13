// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::cache::allocate;
use super::command::encode;
use super::transport::{CardControl, CardTransport, Endpoint};
use super::{
    CardCommand, CardErrorReason as R, CardStage, CardStatus, CommandDelivery, ExchangeRecovery,
    STATUS_BYTES,
};
use crate::security::secure_messaging::{CommandApduView, ExpectedLength, SecureMessagingSession};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;
pub struct CardResponse {
    pub(super) bytes: SensitiveBytes,
    pub(super) status: CardStatus,
}
impl CardResponse {
    pub fn data(&self) -> &[u8] {
        &self.bytes
    }
    pub fn status(&self) -> CardStatus {
        self.status
    }
}
impl zeroize::ZeroizeOnDrop for CardResponse {}
impl std::fmt::Debug for CardResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardResponse([REDACTED])")
    }
}
pub(super) fn exchange<T: CardTransport>(
    endpoint: &mut Endpoint<T>,
    channel: &mut Option<&mut SecureMessagingSession>,
    command: &CardCommand<'_>,
    stage: CardStage,
    control: &mut dyn CardControl,
) -> Result<CardResponse, R> {
    let view = &command.view;
    let data = view.data();
    let chunk = if command.delivery == CommandDelivery::IndicatedChaining {
        if !endpoint.capabilities.chaining || view.header()[0] != 0 {
            return Err(R::Unsupported);
        }
        endpoint.capabilities.segment_bytes
    } else {
        data.len().max(1)
    };
    let count = data
        .len()
        .max(1)
        .checked_add(chunk.checked_sub(1).ok_or(R::Arithmetic)?)
        .and_then(|v| v.checked_div(chunk))
        .ok_or(R::Arithmetic)?;
    if count > endpoint.capabilities.exchanges {
        return Err(R::Budget);
    }
    let mut budget = endpoint.capabilities.exchanges;
    for index in 0..count {
        let start = index.checked_mul(chunk).ok_or(R::Arithmetic)?;
        let end = start
            .checked_add(chunk)
            .ok_or(R::Arithmetic)?
            .min(data.len());
        let final_part = index.checked_add(1) == Some(count);
        let mut header = view.header();
        if !final_part {
            header[0] |= 0x10;
        }
        let part = CommandApduView::new(
            header,
            data.get(start..end).ok_or(R::Bounds)?,
            if final_part {
                view.expected_length()
            } else {
                None
            },
        )?;
        let result = recover(
            endpoint,
            channel,
            &part,
            if final_part {
                command.recovery
            } else {
                ExchangeRecovery::Never
            },
            &mut budget,
            stage,
            control,
        )?;
        if final_part {
            return Ok(result);
        }
        // ISO command chaining only acknowledges intermediate segments. Neither
        // response data nor continuation status is a completed chain response.
        if !result.status.is_success() || !result.data().is_empty() {
            return Err(R::Structure);
        }
    }
    Err(R::State)
}
fn recover<T: CardTransport>(
    endpoint: &mut Endpoint<T>,
    channel: &mut Option<&mut SecureMessagingSession>,
    original: &CommandApduView<'_>,
    recovery: ExchangeRecovery,
    budget: &mut usize,
    stage: CardStage,
    control: &mut dyn CardControl,
) -> Result<CardResponse, R> {
    let capacity = usize::try_from(original.expected_length().map_or(0, ExpectedLength::value))
        .map_err(|_| R::Arithmetic)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| R::Allocation)?;
    let allowed = recovery == ExchangeRecovery::ReadOnly
        && matches!(original.header()[1], 0xb0 | 0xb1 | 0xc0);
    let mut header = original.header();
    let mut data = original.data();
    let mut expected = original.expected_length();
    let mut corrected = false;
    loop {
        *budget = budget.checked_sub(1).ok_or(R::Budget)?;
        let current = CommandApduView::new(header, data, expected)?;
        let result = once(endpoint, channel, &current, stage, control)?;
        if let Some(length) = result.status.corrected_length() {
            // Only an authenticated status reaches this branch under SM. Never
            // restore a counter/key snapshot or retry an ambiguous transmission.
            if !allowed || corrected || !result.data().is_empty() || expected.is_none() {
                return Err(R::Denied(result.status.word()));
            }
            let remaining = capacity.checked_sub(bytes.len()).ok_or(R::Bounds)?;
            if usize::try_from(length).map_err(|_| R::Arithmetic)? > remaining {
                return Err(R::Bounds);
            }
            expected = Some(ExpectedLength::new(length)?);
            corrected = true;
            continue;
        }
        let total = bytes
            .len()
            .checked_add(result.data().len())
            .ok_or(R::Arithmetic)?;
        if total > capacity {
            return Err(R::Bounds);
        }
        bytes.extend_from_slice(result.data());
        if let Some(length) = result.status.remaining() {
            if !allowed || bytes.len() == capacity {
                return Err(R::Denied(result.status.word()));
            }
            let remaining = capacity.checked_sub(bytes.len()).ok_or(R::Arithmetic)?;
            let expected_bytes = length.min(u32::try_from(remaining).map_err(|_| R::Arithmetic)?);
            // ISO 7816 status 6100 means up to 256 bytes, not an empty response.
            header = [0, 0xc0, 0, 0];
            data = &[];
            expected = Some(ExpectedLength::new(expected_bytes)?);
            corrected = false;
            continue;
        }
        return Ok(CardResponse {
            bytes: SensitiveBytes::from_vec(std::mem::take(&mut *bytes)),
            status: result.status,
        });
    }
}
fn once<T: CardTransport>(
    endpoint: &mut Endpoint<T>,
    channel: &mut Option<&mut SecureMessagingSession>,
    view: &CommandApduView<'_>,
    stage: CardStage,
    control: &mut dyn CardControl,
) -> Result<CardResponse, R> {
    let plain = encode(view)?;
    let wrapped = channel
        .as_deref_mut()
        .map(|s| {
            s.wrap_command(CommandApduView::new(
                view.header(),
                view.data(),
                view.expected_length(),
            )?)
        })
        .transpose()?;
    let command = wrapped.as_ref().map_or(plain.as_slice(), |w| w.encoded());
    let extended = command.len() > super::SHORT_CARD_COMMAND_BYTES
        || view.expected_length().is_some_and(|v| v.value() > 256);
    if extended && !endpoint.capabilities.extended {
        return Err(R::Unsupported);
    }
    let mut raw = Zeroizing::new(allocate(endpoint.capabilities.response_bytes)?);
    let size = endpoint.raw(command, &mut raw, stage, control)?;
    if let Some(session) = channel.as_deref_mut() {
        let response = session.unwrap_response(raw.get(..size).ok_or(R::Bounds)?)?;
        return Ok(CardResponse {
            bytes: copy(response.data())?,
            status: CardStatus::new(response.status_word()),
        });
    }
    let end = size.checked_sub(STATUS_BYTES).ok_or(R::Structure)?;
    let status = raw.get(end..size).ok_or(R::Structure)?;
    let expected = usize::try_from(view.expected_length().map_or(0, ExpectedLength::value))
        .map_err(|_| R::Arithmetic)?;
    if end > expected {
        return Err(R::Bounds);
    }
    Ok(CardResponse {
        bytes: copy(raw.get(..end).ok_or(R::Bounds)?)?,
        status: CardStatus::new(u16::from_be_bytes([status[0], status[1]])),
    })
}
pub(super) fn copy(raw: &[u8]) -> Result<SensitiveBytes, R> {
    let mut bytes = Zeroizing::new(allocate(raw.len())?);
    bytes.copy_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
