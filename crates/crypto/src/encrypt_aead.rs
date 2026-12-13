// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crypto_aes256_gcm::{Aes256GcmKey, Aes256GcmNonce, EncryptRequest, encrypt};
use rmrtd_types::passport::{ErrorReason, PassportValidationError};
use zeroize::Zeroizing;

const MAX_PLAINTEXT_BYTES: usize = 16_777_216;
const MAX_AAD_BYTES: usize = 65_536;
const GCM_TAG_LENGTH: usize = 16;

/// Encrypt a borrowed plaintext through the shared primitive and protect owned output.
/// The caller owns the nonce-uniqueness policy for its key.
pub fn encrypt_aes256_gcm_detached(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, [u8; GCM_TAG_LENGTH]), PassportValidationError> {
    // Local resource limits apply before the primitive allocates a ciphertext.
    if plaintext.len() > MAX_PLAINTEXT_BYTES || aad.len() > MAX_AAD_BYTES {
        return Err(PassportValidationError::Validation(
            ErrorReason::SizeViolation,
        ));
    }
    let key = Aes256GcmKey::from_slice(key).map_err(|_| failure())?;
    let nonce = Aes256GcmNonce::from_slice(nonce).map_err(|_| failure())?;
    let combined = encrypt(&EncryptRequest {
        key: &key,
        nonce,
        aad,
        plaintext,
    })
    .map_err(|_| failure())?;
    let mut bytes = Zeroizing::new(combined.into_vec());
    let split = bytes
        .len()
        .checked_sub(GCM_TAG_LENGTH)
        .ok_or_else(failure)?;
    let tag = <[u8; GCM_TAG_LENGTH]>::try_from(&bytes[split..]).map_err(|_| failure())?;
    bytes.truncate(split);
    Ok((bytes, tag))
}

fn failure() -> PassportValidationError {
    PassportValidationError::Validation(ErrorReason::CryptoOperationFailed)
}
