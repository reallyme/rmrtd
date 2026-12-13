// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{KdfSuite, PrimitiveErrorReason as Reason, SecretBytes};
use crate::protocol_primitives;
use cipher::KeyInit;
use cmac::{Cmac, Mac};
use rmrtd_types::SensitiveBytes;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherDirection {
    Encrypt,
    Decrypt,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockMode {
    Ecb,
    Cbc,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    AesCmac,
    RetailDesMethod2,
}
pub fn cipher_no_padding(
    suite: KdfSuite,
    direction: CipherDirection,
    mode: BlockMode,
    key: &SecretBytes,
    iv: &[u8],
    message: &[u8],
) -> Result<SensitiveBytes, Reason> {
    let block = if suite == KdfSuite::TripleDes { 8 } else { 16 };
    let expected = match suite {
        KdfSuite::TripleDes => 24,
        KdfSuite::Aes128 => 16,
        KdfSuite::Aes192 => 24,
        KdfSuite::Aes256 => 32,
    };
    if message.len() > super::MAX_PRIMITIVE_BYTES {
        return Err(Reason::Size);
    }
    if key.expose_secret().len() != expected
        || message.is_empty()
        || !message.len().is_multiple_of(block)
        || (mode == BlockMode::Cbc && iv.len() != block)
        || (mode == BlockMode::Ecb && !iv.is_empty())
    {
        return Err(Reason::Length);
    }
    let key = key.expose_secret();
    match (suite, direction, mode) {
        (KdfSuite::TripleDes, CipherDirection::Encrypt, BlockMode::Cbc) => {
            protocol_primitives::triple_des_cbc_encrypt_nopad(key, message, iv)
        }
        (KdfSuite::TripleDes, CipherDirection::Decrypt, BlockMode::Cbc) => {
            protocol_primitives::triple_des_cbc_decrypt_nopad(key, message, iv)
        }
        (KdfSuite::TripleDes, CipherDirection::Encrypt, BlockMode::Ecb) => {
            protocol_primitives::block_modes::ecb_encrypt_nopad::<des::TdesEde3>(key, message, 8)
        }
        (KdfSuite::TripleDes, CipherDirection::Decrypt, BlockMode::Ecb) => {
            protocol_primitives::block_modes::ecb_decrypt_nopad::<des::TdesEde3>(key, message, 8)
        }
        (_, CipherDirection::Encrypt, BlockMode::Cbc) => {
            protocol_primitives::aes_cbc_encrypt_nopad(key, message, iv)
        }
        (_, CipherDirection::Decrypt, BlockMode::Cbc) => {
            protocol_primitives::aes_cbc_decrypt_nopad(key, message, iv)
        }
        (_, CipherDirection::Encrypt, BlockMode::Ecb) => {
            protocol_primitives::aes_ecb_encrypt_nopad(key, message)
        }
        (KdfSuite::Aes128, CipherDirection::Decrypt, BlockMode::Ecb) => {
            protocol_primitives::block_modes::ecb_decrypt_nopad::<aes::Aes128>(key, message, 16)
        }
        (KdfSuite::Aes192, CipherDirection::Decrypt, BlockMode::Ecb) => {
            protocol_primitives::block_modes::ecb_decrypt_nopad::<aes::Aes192>(key, message, 16)
        }
        (KdfSuite::Aes256, CipherDirection::Decrypt, BlockMode::Ecb) => {
            protocol_primitives::block_modes::ecb_decrypt_nopad::<aes::Aes256>(key, message, 16)
        }
    }
    .map_err(|_| Reason::Provider)
}
pub fn compute_mac(
    algorithm: MacAlgorithm,
    key: &SecretBytes,
    message: &[u8],
) -> Result<SensitiveBytes, Reason> {
    if message.len() > super::MAX_PRIMITIVE_BYTES {
        return Err(Reason::Size);
    }
    let key = key.expose_secret();
    match algorithm {
        MacAlgorithm::AesCmac => {
            macro_rules! run {
                ($cipher:ty) => {{
                    let mut mac = <Cmac<$cipher> as KeyInit>::new_from_slice(key)
                        .map_err(|_| Reason::Length)?;
                    mac.update(message);
                    let tag = zeroize::Zeroizing::new(mac.finalize().into_bytes());
                    super::octets::copy(&tag)
                }};
            }
            match key.len() {
                16 => run!(aes::Aes128),
                24 => run!(aes::Aes192),
                32 => run!(aes::Aes256),
                _ => Err(Reason::Length),
            }
        }
        MacAlgorithm::RetailDesMethod2 => {
            if key.len() != 16 && !(key.len() == 24 && crate::ct_eq(&key[..8], &key[16..])) {
                return Err(Reason::Length);
            }
            let padded = super::pad_method2(message, super::PaddingBlock::Des8)?;
            let encrypted = protocol_primitives::des_cbc_encrypt_nopad(&key[..8], &padded, &[0; 8])
                .map_err(|_| Reason::Provider)?;
            let start = encrypted.len().checked_sub(8).ok_or(Reason::Arithmetic)?;
            let middle = protocol_primitives::des_cbc_decrypt_nopad(
                &key[8..16],
                &encrypted[start..],
                &[0; 8],
            )
            .map_err(|_| Reason::Provider)?;
            protocol_primitives::des_ecb_encrypt_nopad(&key[..8], &middle)
                .map_err(|_| Reason::Provider)
        }
    }
}
