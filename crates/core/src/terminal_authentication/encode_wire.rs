// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::key::{concat, frame};
use super::{TaErrorReason as R, TaStage, ValidatedTaChain};
use rmrtd_types::SensitiveBytes;

/// Capabilities explicitly established by the caller from peer/transport limits.
/// Extended and chained modes require indicated chip support and buffer sizes
/// (ICAO 9303-11 9.3.1/.2); there is no automatic fallback after delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaWireMode {
    Short,
    Extended,
    Chained,
}
// Local protected-short budget leaves room for AES padding, DO87 and DO8E.
const SEGMENT_BYTES: usize = 220;
// Conservative allocation reserve for a 4 KiB certificate split into protected
// short segments, including its preceding issuer-selection command.
const MAX_UPLOAD_COMMANDS_PER_CERTIFICATE: usize = 21;
pub struct TaCommand {
    bytes: SensitiveBytes,
    pub(super) stage: TaStage,
}
impl TaCommand {
    pub fn encoded(&self) -> &[u8] {
        &self.bytes
    }
    pub fn stage(&self) -> TaStage {
        self.stage
    }
}
impl zeroize::ZeroizeOnDrop for TaCommand {}
fn command(header: [u8; 4], data: &[u8], mode: TaWireMode, stage: TaStage) -> Result<TaCommand, R> {
    let size = u16::try_from(data.len()).map_err(|_| R::Length)?;
    if data.len() > SEGMENT_BYTES && mode != TaWireMode::Extended {
        return Err(R::Size);
    }
    let length = if data.len() > 255 {
        concat(&[&[0], &size.to_be_bytes()])?
    } else {
        concat(&[&[u8::try_from(size).map_err(|_| R::Length)?]])?
    };
    Ok(TaCommand {
        bytes: concat(&[&header, &length, data])?,
        stage,
    })
}
fn data_commands(
    header: [u8; 4],
    data: &[u8],
    mode: TaWireMode,
    stage: TaStage,
) -> Result<Vec<TaCommand>, R> {
    if data.is_empty() || data.len() > super::MAX_CVC_BYTES {
        return Err(R::Size);
    }
    let mut result = Vec::new();
    let chunk = if mode == TaWireMode::Chained {
        SEGMENT_BYTES
    } else {
        data.len()
    };
    let count = data
        .len()
        .checked_add(chunk.checked_sub(1).ok_or(R::Arithmetic)?)
        .and_then(|n| n.checked_div(chunk))
        .ok_or(R::Arithmetic)?;
    result.try_reserve_exact(count).map_err(|_| R::Allocation)?;
    for (index, part) in data.chunks(chunk).enumerate() {
        let mut header = header;
        if index.checked_add(1) != Some(count) {
            header[0] |= 0x10;
        }
        result.push(command(header, part, mode, stage)?);
    }
    Ok(result)
}
pub(super) fn plan(chain: &ValidatedTaChain<'_>, mode: TaWireMode) -> Result<Vec<TaCommand>, R> {
    // Reject a capability mismatch before sending any certificate or challenge.
    if mode == TaWireMode::Short && chain.terminal_key.signature_bytes > SEGMENT_BYTES {
        return Err(R::Size);
    }
    let mut result = Vec::new();
    let count = chain
        .certificates
        .len()
        .checked_mul(MAX_UPLOAD_COMMANDS_PER_CERTIFICATE)
        .and_then(|n| n.checked_add(1))
        .ok_or(R::Arithmetic)?;
    result.try_reserve_exact(count).map_err(|_| R::Allocation)?;
    for cert in &chain.certificates {
        let reference = frame(&[0x83], cert.authority().encoded())?;
        result.push(command(
            [0, 0x22, 0x81, 0xb6],
            &reference,
            mode,
            TaStage::SelectIssuer,
        )?);
        result.extend(data_commands(
            [0, 0x2a, 0, 0xbe],
            cert.upload_data(),
            mode,
            TaStage::Certificate,
        )?);
    }
    let reference = frame(&[0x83], chain.terminal_reference()?)?;
    result.push(command(
        [0, 0x22, 0x81, 0xa4],
        &reference,
        mode,
        TaStage::SelectTerminal,
    )?);
    Ok(result)
}
pub(super) fn challenge() -> Result<TaCommand, R> {
    Ok(TaCommand {
        bytes: concat(&[&[0, 0x84, 0, 0, super::TA_CHALLENGE_BYTES]])?,
        stage: TaStage::Challenge,
    })
}
pub(super) fn authenticate(signature: &[u8], mode: TaWireMode) -> Result<Vec<TaCommand>, R> {
    data_commands([0, 0x82, 0, 0], signature, mode, TaStage::Authenticate)
}
