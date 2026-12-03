// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit};
use rmrtd_types::SensitiveBytes;
use rmrtd_types::passport::{ErrorReason, PassportValidationError};
use zeroize::Zeroizing;

pub(super) fn normalize_3des_key(
    key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PassportValidationError> {
    if key.len() == 24 {
        return Ok(Zeroizing::new(key.to_vec()));
    }
    if key.len() == 16 {
        let mut fixed = Zeroizing::new(Vec::with_capacity(24));
        fixed.extend_from_slice(key);
        fixed.extend_from_slice(&key[..8]);
        return Ok(fixed);
    }
    Err(PassportValidationError::ProtocolPrimitive(
        ErrorReason::InvalidInput,
    ))
}

pub(crate) fn ecb_encrypt_nopad<C>(
    key: &[u8],
    message: &[u8],
    block_size: usize,
) -> Result<SensitiveBytes, PassportValidationError>
where
    C: KeyInit + BlockCipherEncrypt + BlockSizeUser,
{
    require_block_input("ECB", message, block_size)?;
    let cipher = C::new_from_slice(key)
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidInput))?;
    let mut out = Zeroizing::new(message.to_vec());
    for chunk in out.chunks_exact_mut(block_size) {
        let block = <&mut cipher::Block<C>>::try_from(&mut *chunk)
            .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidLength))?;
        cipher.encrypt_block(block);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}

pub(super) fn cbc_encrypt_nopad<C>(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
    block_size: usize,
) -> Result<SensitiveBytes, PassportValidationError>
where
    C: KeyInit + BlockCipherEncrypt + BlockSizeUser,
{
    require_block_input("CBC encrypt", message, block_size)?;
    if iv.len() != block_size {
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        ));
    }

    let cipher = C::new_from_slice(key)
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidInput))?;
    let mut out = Zeroizing::new(message.to_vec());
    let mut previous = Zeroizing::new(iv.to_vec());

    for chunk in out.chunks_exact_mut(block_size) {
        for (idx, value) in chunk.iter_mut().enumerate() {
            *value ^= previous[idx];
        }
        let block = <&mut cipher::Block<C>>::try_from(&mut *chunk)
            .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidLength))?;
        cipher.encrypt_block(block);
        previous.copy_from_slice(chunk);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}

pub(super) fn cbc_decrypt_nopad<C>(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
    block_size: usize,
) -> Result<SensitiveBytes, PassportValidationError>
where
    C: KeyInit + BlockCipherDecrypt + BlockSizeUser,
{
    require_block_input("CBC decrypt", message, block_size)?;
    if iv.len() != block_size {
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        ));
    }

    let cipher = C::new_from_slice(key)
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidInput))?;
    let mut out = Zeroizing::new(message.to_vec());
    let mut previous = Zeroizing::new(iv.to_vec());

    for chunk in out.chunks_exact_mut(block_size) {
        let current_ciphertext = Zeroizing::new(chunk.to_vec());
        let block = <&mut cipher::Block<C>>::try_from(&mut *chunk)
            .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidLength))?;
        cipher.decrypt_block(block);
        for (idx, value) in chunk.iter_mut().enumerate() {
            *value ^= previous[idx];
        }
        previous.copy_from_slice(current_ciphertext.as_slice());
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}

pub(super) fn require_block_input(
    operation: &str,
    message: &[u8],
    block_size: usize,
) -> Result<(), PassportValidationError> {
    if block_size == 0 {
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        ));
    }
    if message.len() > crate::primitives::MAX_PRIMITIVE_BYTES {
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::SizeViolation,
        ));
    }
    if message.is_empty() || !message.len().is_multiple_of(block_size) {
        let _ = operation;
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        ));
    }
    Ok(())
}

pub(crate) fn ecb_decrypt_nopad<C>(
    key: &[u8],
    message: &[u8],
    block_size: usize,
) -> Result<SensitiveBytes, PassportValidationError>
where
    C: KeyInit + BlockCipherDecrypt + BlockSizeUser,
{
    require_block_input("ECB decrypt", message, block_size)?;
    let cipher = C::new_from_slice(key)
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidInput))?;
    let mut out = Zeroizing::new(message.to_vec());
    for chunk in out.chunks_exact_mut(block_size) {
        let block = <&mut cipher::Block<C>>::try_from(&mut *chunk)
            .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::InvalidLength))?;
        cipher.decrypt_block(block);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
