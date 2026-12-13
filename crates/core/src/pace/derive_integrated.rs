// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceErrorReason as Reason, PaceSuite};
use rmrtd_crypto::prime_groups::GroupElement;
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, KdfSuite, SecretBytes, cipher_no_padding,
};
use zeroize::Zeroizing;

// ICAO Doc 9303-11 4.4.3.3.2, Figure 2. These are protocol constants,
// not interchangeable with an implementation-selected hash-to-curve suite.
const C0_128: [u8; 16] = [
    0xa6, 0x68, 0x89, 0x2a, 0x7c, 0x41, 0xe3, 0xca, 0x73, 0x9f, 0x40, 0xb0, 0x57, 0xd8, 0x59, 0x04,
];
const C1_128: [u8; 16] = [
    0xa4, 0xe1, 0x36, 0xac, 0x72, 0x5f, 0x73, 0x8b, 0x01, 0xc1, 0xf6, 0x02, 0x17, 0xc1, 0x88, 0xad,
];
const C0_256: [u8; 32] = [
    0xd4, 0x63, 0xd6, 0x52, 0x34, 0x12, 0x4e, 0xf7, 0x89, 0x70, 0x54, 0x98, 0x6d, 0xca, 0x0a, 0x17,
    0x4e, 0x28, 0xdf, 0x75, 0x8c, 0xba, 0xa0, 0x3f, 0x24, 0x06, 0x16, 0x41, 0x4d, 0x5a, 0x16, 0x76,
];
const C1_256: [u8; 32] = [
    0x54, 0xbd, 0x72, 0x55, 0xf0, 0xaa, 0xf8, 0x31, 0xbe, 0xc3, 0x42, 0x3f, 0xcf, 0x39, 0xd6, 0x9b,
    0x6c, 0xbf, 0x06, 0x66, 0x77, 0xd0, 0xfa, 0xae, 0x5a, 0xad, 0xd9, 0x9d, 0xf8, 0xe5, 0x35, 0x17,
];

pub(super) fn map(suite: PaceSuite, nonce: &[u8], terminal: &[u8]) -> Result<GroupElement, Reason> {
    if nonce.len() != suite.im_nonce_len() || terminal.len() != suite.mapping_nonce_len() {
        return Err(Reason::Length);
    }
    let group = suite.group()?;
    let (c0, c1): (&[u8], &[u8]) = if nonce.len() == 16 {
        (&C0_128, &C1_128)
    } else {
        (&C0_256, &C1_256)
    };
    let bits = usize::from(suite.domain().bits())
        .checked_add(64)
        .ok_or(Reason::Arithmetic)?;
    let output_bits = nonce.len().checked_mul(8).ok_or(Reason::Arithmetic)?;
    let rounds = bits
        .checked_add(output_bits.checked_sub(1).ok_or(Reason::Arithmetic)?)
        .and_then(|value| value.checked_div(output_bits))
        .ok_or(Reason::Arithmetic)?;
    let length = rounds.checked_mul(nonce.len()).ok_or(Reason::Arithmetic)?;
    let mut input = Zeroizing::new(Vec::new());
    input
        .try_reserve_exact(length)
        .map_err(|_| Reason::Allocation)?;
    let mut key = encrypt(suite, terminal, nonce)?;
    for _ in 0..rounds {
        let width = suite.mapping_nonce_len();
        let previous = key.get(..width).ok_or(Reason::Length)?;
        // Both outputs use the preceding key and a fresh zero IV. The next
        // key is not used to encrypt c1 in the same iteration (Figure 2).
        let next = encrypt(suite, previous, c0)?;
        let block = encrypt(suite, previous, c1)?;
        input.extend_from_slice(&block);
        key = next;
    }
    let field = group.reduce_to_field(&input)?;
    use secrecy::ExposeSecret;
    Ok(group.encode_field(field.expose_secret())?)
}

fn encrypt(
    suite: PaceSuite,
    key: &[u8],
    input: &[u8],
) -> Result<rmrtd_types::SensitiveBytes, Reason> {
    // The construction treats two-key DES as k=128. Its block provider takes
    // the explicit K1||K2||K1 representation, never an invented 192-bit nonce.
    let expanded = if suite.kdf() == KdfSuite::TripleDes {
        if key.len() != 16 {
            return Err(Reason::Length);
        }
        super::wire::concatenate(&[key, key.get(..8).ok_or(Reason::Length)?])?
    } else {
        super::wire::concatenate(&[key])?
    };
    let key = SecretBytes::from_slice(&expanded)?;
    Ok(cipher_no_padding(
        suite.kdf(),
        CipherDirection::Encrypt,
        BlockMode::Cbc,
        &key,
        &[0; 16][..suite.block().bytes()],
        input,
    )?)
}
