// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
pub use crypto_core::{CryptoError, RngOutputKind};
pub use crypto_csprng::{OsSecureRandom, SecureRandom};
use rmrtd_types::passport::{ErrorReason, PassportValidationError};
use zeroize::Zeroize;

pub const MAX_RANDOM_OUTPUT_BYTES: usize = 1_048_576;

/// OS-backed adapter; pure callers can supply their entropy dependency below.
pub fn fill_random(
    output: &mut [u8],
    purpose: RngOutputKind,
) -> Result<(), PassportValidationError> {
    fill_random_with(&mut OsSecureRandom, output, purpose)
}

/// Erase partially written entropy even when a caller-supplied RNG fails.
pub fn fill_random_with(
    rng: &mut impl SecureRandom,
    output: &mut [u8],
    purpose: RngOutputKind,
) -> Result<(), PassportValidationError> {
    if output.is_empty() || output.len() > MAX_RANDOM_OUTPUT_BYTES {
        output.zeroize();
        return Err(PassportValidationError::Validation(
            ErrorReason::InvalidLength,
        ));
    }
    rng.fill_secure(output, purpose).map_err(|_| {
        output.zeroize();
        PassportValidationError::Validation(ErrorReason::ExternalDependencyFailure)
    })
}
