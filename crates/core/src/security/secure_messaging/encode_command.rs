// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CommandApduView, SecureMessagingKeys, WrappedCommand, crypto,
    error::SecureMessagingErrorReason as Reason,
};
use crate::parsing::encoding::encode_frame;
use rmrtd_crypto::primitives::{CipherDirection, pad_method2};
use rmrtd_types::SensitiveBytes;

pub(super) fn wrap(
    keys: &SecureMessagingKeys,
    command: &CommandApduView<'_>,
) -> Result<WrappedCommand, Reason> {
    let mut header = command.header();
    // Preserve ISO 7816 command chaining through the authenticated header;
    // ICAO 9303-11 4.4.4.3 requires it during a protected PACE restart.
    header[0] |= 0x0C;
    let padded_header = pad_method2(&header, keys.suite.block())?;
    let encrypted = if command.data().is_empty() {
        SensitiveBytes::default()
    } else {
        let plaintext = pad_method2(command.data(), keys.suite.block())?;
        let ciphertext = crypto::crypt(keys, CipherDirection::Encrypt, &plaintext)?;
        // ICAO 9303-11 9.8.4: odd INS uses DO85; even INS uses DO87
        // and the 01 padding-content indicator.
        let (tag, value) = if header[1] & 1 == 1 {
            (0x85, ciphertext)
        } else {
            (0x87, crypto::concatenate(&[&[1], &ciphertext])?)
        };
        encode_frame(&[tag], &value).map_err(|_| Reason::Command)?
    };
    let expected = match command.expected_length() {
        Some(value) => {
            let (bytes, width) = value.wire();
            encode_frame(&[0x97], &bytes[..width]).map_err(|_| Reason::Command)?
        }
        None => SensitiveBytes::default(),
    };
    let tag = crypto::mac(
        keys,
        &[keys.counter_bytes(), &padded_header, &encrypted, &expected],
    )?;
    let encoded_mac = encode_frame(&[0x8E], &tag).map_err(|_| Reason::Command)?;
    let body = crypto::concatenate(&[&encrypted, &expected, &encoded_mac])?;
    let length = u16::try_from(body.len()).map_err(|_| Reason::Size)?;
    let extended = body.len() > 255 || command.expected_length().is_some_and(|le| le.value() > 256);
    let output = if extended {
        crypto::concatenate(&[&header, &[0], &length.to_be_bytes(), &body, &[0, 0]])?
    } else {
        let length = u8::try_from(body.len()).map_err(|_| Reason::Size)?;
        crypto::concatenate(&[&header, &[length], &body, &[0]])?
    };
    Ok(WrappedCommand { encoded: output })
}
