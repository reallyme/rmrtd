// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use secrecy::SecretString;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorReason {
    InvalidInput,
    InvalidLength,
    StructuralViolation,
    IntegrityFailure,
    CryptoFailure,
    PolicyViolation,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SharedError {
    #[error("invalid input")]
    InvalidInput,
    #[error("invalid length")]
    InvalidLength,
    #[error("structural violation")]
    StructuralViolation,
    #[error("integrity failure")]
    IntegrityFailure,
    #[error("cryptographic failure")]
    CryptoFailure,
    #[error("policy violation")]
    PolicyViolation,
}

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SecretText(SecretString);

impl SecretText {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(SecretString::from(value))
    }

    #[must_use]
    pub fn expose_secret(&self) -> &str {
        secrecy::ExposeSecret::expose_secret(&self.0)
    }
}

impl core::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}
