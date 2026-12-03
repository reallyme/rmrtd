// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{BacErrorReason, BacStage, BacTransportErrorReason};
use zeroize::Zeroizing;
const RESPONSE_CAPACITY: usize = 42;
const SUCCESS: u16 = 0x9000;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacRetryPolicy {
    Never,
    CorrectedLeOnce,
}
/// Adapters must not retain or log borrowed buffers. Return bytes written,
/// including SW1/SW2. Disconnect/cancellation must never be empty success.
pub trait BacTransport {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, BacTransportErrorReason>;
}
pub(super) fn challenge(
    transport: &mut impl BacTransport,
    retry: BacRetryPolicy,
) -> Result<Zeroizing<[u8; 8]>, BacErrorReason> {
    // ICAO 9303-11 4.3.4.1 and Appendix D.3: exactly eight nonce bytes.
    let mut command = Zeroizing::new([0x00, 0x84, 0x00, 0x00, 0x08]);
    let response = exchange(transport, &mut command[..], retry, BacStage::Challenge)?;
    if response.len() != 8 {
        return Err(BacErrorReason::Length);
    }
    let mut result = Zeroizing::new([0; 8]);
    result.copy_from_slice(&response);
    Ok(result)
}
pub(super) fn authenticate(
    transport: &mut impl BacTransport,
    data: &[u8],
    retry: BacRetryPolicy,
) -> Result<Zeroizing<Vec<u8>>, BacErrorReason> {
    if data.len() != 40 {
        return Err(BacErrorReason::Length);
    }
    // ICAO 9303-11 4.3.4.2 and Appendix D.3: 32-byte cryptogram, 8-byte MAC.
    let mut command = Zeroizing::new([0; 46]);
    command[..5].copy_from_slice(&[0x00, 0x82, 0x00, 0x00, 0x28]);
    command[5..45].copy_from_slice(data);
    command[45] = 0x28;
    let result = exchange(
        transport,
        &mut command[..],
        retry,
        BacStage::MutualAuthentication,
    )?;
    if result.len() != 40 {
        return Err(BacErrorReason::Length);
    }
    Ok(result)
}
fn exchange(
    transport: &mut impl BacTransport,
    command: &mut [u8],
    retry: BacRetryPolicy,
    stage: BacStage,
) -> Result<Zeroizing<Vec<u8>>, BacErrorReason> {
    let mut response = Zeroizing::new([0; RESPONSE_CAPACITY]);
    for attempt in 0..2 {
        response.fill(0);
        let length = transport
            .transmit(command, &mut response[..])
            .map_err(|reason| BacErrorReason::Transport { stage, reason })?;
        if !(2..=RESPONSE_CAPACITY).contains(&length) {
            return Err(BacErrorReason::Length);
        }
        let data_end = length.checked_sub(2).ok_or(BacErrorReason::Length)?;
        let status = response
            .get(data_end..length)
            .ok_or(BacErrorReason::Length)?;
        let status_word = u16::from_be_bytes([status[0], status[1]]);
        if status_word == SUCCESS {
            let mut result = Zeroizing::new(Vec::new());
            result.try_reserve_exact(data_end).map_err(|_| {
                BacErrorReason::Primitive(
                    rmrtd_crypto::primitives::PrimitiveErrorReason::Allocation,
                )
            })?;
            result.extend_from_slice(&response[..data_end]);
            return Ok(result);
        }
        // A corrected-length status authorizes at most one exact command retry.
        // Never replay authentication on denial, warning or transport failure.
        if retry == BacRetryPolicy::CorrectedLeOnce
            && attempt == 0
            && data_end == 0
            && status[0] == 0x6C
        {
            let le = command.last_mut().ok_or(BacErrorReason::Length)?;
            *le = status[1];
            continue;
        }
        return Err(BacErrorReason::Denied { stage, status_word });
    }
    Err(BacErrorReason::Length)
}
