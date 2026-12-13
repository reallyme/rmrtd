// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CaAgreement, CaCommandMode, CaErrorReason as R, CaStage, CaWireMode};
use crate::parsing::encoding::encode_frame;
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;
const MAX_COMMAND_BYTES: usize = 512;
// 220 inner bytes plus a three-byte 7C header leave space for AES padding,
// DO87, DO97 and DO8E in a protected short APDU. This is a local wire budget.
const CHAIN_SEGMENT_BYTES: usize = 220;
const MAX_PROTECTED_SHORT_COMMAND_DATA: usize = 223;
pub struct CaCommand {
    bytes: SensitiveBytes,
    pub(super) stage: CaStage,
    pub(super) last: bool,
}
impl CaCommand {
    pub fn encoded(&self) -> &[u8] {
        &self.bytes
    }
    pub fn is_final(&self) -> bool {
        self.last
    }
    pub fn stage(&self) -> CaStage {
        self.stage
    }
}
impl zeroize::ZeroizeOnDrop for CaCommand {}
pub(super) fn concatenate(parts: &[&[u8]]) -> Result<SensitiveBytes, R> {
    let size = parts
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.len()).ok_or(R::Arithmetic))?;
    if size > MAX_COMMAND_BYTES {
        return Err(R::Size);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(size).map_err(|_| R::Allocation)?;
    for part in parts {
        out.extend_from_slice(part)
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
fn frame(tag: u8, value: &[u8]) -> Result<SensitiveBytes, R> {
    encode_frame(&[tag], value).map_err(|_| R::Structure)
}
fn command(
    header: [u8; 4],
    data: &[u8],
    le: bool,
    stage: CaStage,
    last: bool,
) -> Result<CaCommand, R> {
    let length = if data.len() > 255 {
        let n = u16::try_from(data.len())
            .map_err(|_| R::Length)?
            .to_be_bytes();
        concatenate(&[&[0], &n])?
    } else {
        concatenate(&[&[u8::try_from(data.len()).map_err(|_| R::Length)?]])?
    };
    let tail = if !le {
        &[][..]
    } else if data.len() > 255 {
        &[1, 0][..]
    } else {
        &[0][..]
    };
    Ok(CaCommand {
        bytes: concatenate(&[&header, &length, data, tail])?,
        stage,
        last,
    })
}
pub(super) fn commands(agreement: &CaAgreement, wire: CaWireMode) -> Result<Vec<CaCommand>, R> {
    let id = agreement
        .key_id
        .map(|id| {
            let raw = id.to_be_bytes();
            let start = raw.iter().position(|v| *v != 0).unwrap_or(3);
            frame(0x84, &raw[start..])
        })
        .transpose()?;
    let mut result = Vec::new();
    result.try_reserve_exact(4).map_err(|_| R::Allocation)?;
    if agreement.suite.command_mode() == CaCommandMode::Kat {
        let key = frame(0x91, agreement.public_value())?;
        let body = concatenate(&[&key, id.as_deref().unwrap_or(&[])])?;
        // MSE is never chained (ICAO 9303-11 9.3.2). Large DH KAT data
        // therefore requires an explicitly enabled extended transport.
        if wire == CaWireMode::Chained && body.len() > MAX_PROTECTED_SHORT_COMMAND_DATA {
            return Err(R::Size);
        }
        result.push(command(
            [0, 0x22, 0x41, 0xa6],
            &body,
            false,
            CaStage::Agreement,
            true,
        )?);
        return Ok(result);
    }
    let oid = frame(0x80, agreement.suite.oid_value())?;
    let select = concatenate(&[&oid, id.as_deref().unwrap_or(&[])])?;
    result.push(command(
        [0, 0x22, 0x41, 0xa4],
        &select,
        false,
        CaStage::Select,
        false,
    )?);
    let key = frame(0x80, agreement.public_value())?;
    let segment_size = if wire == CaWireMode::Extended {
        key.len()
    } else {
        CHAIN_SEGMENT_BYTES
    };
    let count = key
        .len()
        .checked_add(segment_size.checked_sub(1).ok_or(R::Arithmetic)?)
        .and_then(|n| n.checked_div(segment_size))
        .ok_or(R::Arithmetic)?;
    for (index, segment) in key.chunks(segment_size).enumerate() {
        let last = index.checked_add(1) == Some(count);
        let body = frame(0x7c, segment)?;
        result.push(command(
            [if last { 0 } else { 0x10 }, 0x86, 0, 0],
            &body,
            true,
            CaStage::Agreement,
            last,
        )?);
    }
    Ok(result)
}
pub(super) fn validate_response(command: &CaCommand, data: &[u8], status: u16) -> Result<(), R> {
    if status != 0x9000 {
        return Err(R::Denied(status));
    }
    // CA v1 contains no nonce or token (BSI TR-03110-3 B.2). Only GA
    // responses carry the required empty Dynamic Authentication Data object.
    let expected = if command.stage == CaStage::Select || command.encoded().get(1) == Some(&0x22) {
        &[][..]
    } else {
        &[0x7c, 0][..]
    };
    if data != expected {
        return Err(R::Structure);
    }
    Ok(())
}
