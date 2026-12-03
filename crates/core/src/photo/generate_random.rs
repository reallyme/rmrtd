// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::PHOTO_NONCE_LEN;
use crate::errors::{ErrorReason, PassportValidationError};
use crate::memory::FixedSecret32;
use zeroize::Zeroize;

pub(super) fn random_nonce() -> Result<[u8; PHOTO_NONCE_LEN], PassportValidationError> {
    let mut nonce = [0_u8; PHOTO_NONCE_LEN];
    rmrtd_crypto::random::fill_random(&mut nonce, rmrtd_crypto::random::RngOutputKind::Generic)?;
    Ok(nonce)
}

pub(super) fn random_key() -> Result<FixedSecret32, PassportValidationError> {
    let mut key_bytes = zeroize::Zeroizing::new([0_u8; 32]);
    rmrtd_crypto::random::fill_random(
        key_bytes.as_mut_slice(),
        rmrtd_crypto::random::RngOutputKind::Generic,
    )?;
    let key = FixedSecret32::from_slice(
        key_bytes.as_slice(),
        crate::errors::ValidationContext::PhotoAes256Key,
    )
    .map_err(|_| PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::PhotoAes256Key,
        reason: ErrorReason::InvalidLength,
    })?;
    key_bytes.zeroize();
    Ok(key)
}
