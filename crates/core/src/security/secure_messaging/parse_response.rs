// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    ExpectedLength, MAX_RESPONSE_APDU_BYTES, SecureMessagingKeys, SecureMessagingResponse, crypto,
    error::SecureMessagingErrorReason as Reason,
};
use crate::parsing::ber_tlv::parse_tlv_prefix;
use rmrtd_crypto::primitives::{CipherDirection, unpad_method2};
use rmrtd_types::SensitiveBytes;

pub(super) fn unwrap(
    keys: &SecureMessagingKeys,
    raw: &[u8],
    ins: u8,
    expected: Option<ExpectedLength>,
) -> Result<SecureMessagingResponse, Reason> {
    if raw.len() > MAX_RESPONSE_APDU_BYTES {
        return Err(Reason::ResponseAuthentication);
    }
    let data_end = raw
        .len()
        .checked_sub(2)
        .ok_or(Reason::ResponseAuthentication)?;
    let (body, trailer) = raw.split_at(data_end);
    let [sw1, sw2] = trailer else {
        return Err(Reason::ResponseAuthentication);
    };
    let outer_status = u16::from_be_bytes([*sw1, *sw2]);
    let (first, consumed) = parse_tlv_prefix(body).map_err(|_| Reason::ResponseAuthentication)?;
    let (encrypted, status_start) = if first.tag == 0x85 || first.tag == 0x87 {
        (Some(first), consumed)
    } else {
        (None, 0)
    };
    let (status, status_bytes) = parse_tlv_prefix(
        body.get(status_start..)
            .ok_or(Reason::ResponseAuthentication)?,
    )
    .map_err(|_| Reason::ResponseAuthentication)?;
    if status.tag != 0x99 || status.value.len() != 2 {
        return Err(Reason::ResponseAuthentication);
    }
    let mac_start = status_start
        .checked_add(status_bytes)
        .ok_or(Reason::Arithmetic)?;
    let (mac, mac_bytes) = parse_tlv_prefix(
        body.get(mac_start..)
            .ok_or(Reason::ResponseAuthentication)?,
    )
    .map_err(|_| Reason::ResponseAuthentication)?;
    if mac.tag != 0x8E
        || mac.value.len() != 8
        || mac_start.checked_add(mac_bytes) != Some(body.len())
    {
        return Err(Reason::ResponseAuthentication);
    }
    // ICAO 9303-11 9.8.1/9.8.4: authenticate the received object encodings
    // before any cipher or unpadding operation; do not re-encode the MAC input.
    let calculated = crypto::mac(keys, &[keys.counter_bytes(), &body[..mac_start]])?;
    if !rmrtd_crypto::ct_eq(&calculated, mac.value) {
        return Err(Reason::ResponseAuthentication);
    }
    let status = u16::from_be_bytes([status.value[0], status.value[1]]);
    // ICAO 9303-11 §9.8.4 Figure 6 carries the command status in DO99 and
    // shows it repeated in the trailer. Also accept 9000 framing for a
    // protected command error. An unauthenticated trailer cannot override DO99.
    if outer_status != 0x9000 && outer_status != status {
        return Err(Reason::ResponseAuthentication);
    }
    let data = match encrypted {
        None => SensitiveBytes::default(),
        Some(value) => {
            let ciphertext = if ins & 1 == 1 {
                if value.tag != 0x85 {
                    return Err(Reason::ResponseAuthentication);
                }
                value.value
            } else {
                if value.tag != 0x87 || value.value.first() != Some(&1) {
                    return Err(Reason::ResponseAuthentication);
                }
                value.value.get(1..).ok_or(Reason::ResponseAuthentication)?
            };
            let plaintext = crypto::crypt(keys, CipherDirection::Decrypt, ciphertext)?;
            let unpadded = unpad_method2(&plaintext, keys.suite.block())?;
            // Local canonical-padding policy: the encoder adds at most one
            // block of padding; extra authenticated zero blocks are ambiguous.
            let padding = plaintext
                .len()
                .checked_sub(unpadded.len())
                .ok_or(Reason::Arithmetic)?;
            if padding > keys.suite.block().bytes() {
                return Err(Reason::ResponseAuthentication);
            }
            if unpadded.is_empty() {
                return Err(Reason::ResponseAuthentication);
            }
            crypto::concatenate(&[unpadded])?
        }
    };
    let maximum = usize::try_from(expected.map_or(0, ExpectedLength::value))
        .map_err(|_| Reason::Arithmetic)?;
    if data.len() > maximum {
        return Err(Reason::ResponseAuthentication);
    }
    Ok(SecureMessagingResponse { data, status })
}
