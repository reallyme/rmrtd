// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    SecureMessagingKeys, SecureMessagingSuite, error::SecureMessagingErrorReason as Reason,
};
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, MacAlgorithm, cipher_no_padding, compute_mac, pad_method2,
};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;

pub(super) fn buffer(length: usize) -> Result<Zeroizing<Vec<u8>>, Reason> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(length)
        .map_err(|_| Reason::Allocation)?;
    Ok(output)
}
pub(super) fn concatenate(parts: &[&[u8]]) -> Result<SensitiveBytes, Reason> {
    let size = parts.iter().try_fold(0_usize, |total, part| {
        total.checked_add(part.len()).ok_or(Reason::Arithmetic)
    })?;
    let mut output = buffer(size)?;
    for part in parts {
        output.extend_from_slice(part);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *output)))
}
pub(super) fn crypt(
    keys: &SecureMessagingKeys,
    direction: CipherDirection,
    input: &[u8],
) -> Result<SensitiveBytes, Reason> {
    // ICAO 9303-11 9.8.6.1/9.8.7.1: zero IV for 3DES; AES encrypts
    // the full current SSC in ECB to obtain the CBC IV.
    let iv = if keys.suite == SecureMessagingSuite::TripleDes {
        concatenate(&[&[0; 8]])?
    } else {
        cipher_no_padding(
            keys.suite.kdf(),
            CipherDirection::Encrypt,
            BlockMode::Ecb,
            &keys.encryption,
            &[],
            keys.counter_bytes(),
        )?
    };
    Ok(cipher_no_padding(
        keys.suite.kdf(),
        direction,
        BlockMode::Cbc,
        &keys.encryption,
        &iv,
        input,
    )?)
}
pub(super) fn mac(keys: &SecureMessagingKeys, parts: &[&[u8]]) -> Result<SensitiveBytes, Reason> {
    let message = concatenate(parts)?;
    let full = if keys.suite == SecureMessagingSuite::TripleDes {
        compute_mac(
            MacAlgorithm::RetailDesMethod2,
            &keys.authentication,
            &message,
        )?
    } else {
        let padded = pad_method2(&message, keys.suite.block())?;
        compute_mac(MacAlgorithm::AesCmac, &keys.authentication, &padded)?
    };
    // ICAO 9303-11 9.8.6.2/9.8.7.2: exactly eight leftmost MAC octets
    // go on the wire; the full AES-CMAC is not an alternate profile here.
    concatenate(&[full.get(..8).ok_or(Reason::Key)?])
}
