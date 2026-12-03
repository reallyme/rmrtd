// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DataGroupValidationError;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub type SensitiveText = SecretString;
pub const MAX_MRZ_LEN: usize = 91;
pub const MAX_SOD_LEN: usize = 32 * 1024;
pub const MAX_FACE_LEN: usize = 128 * 1024;

pub use rmrtd_types::SensitiveBytes;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FixedSecret<const N: usize> {
    bytes: SecretBox<[u8; N]>,
}

impl<const N: usize> FixedSecret<N> {
    pub fn from_slice(
        value: &[u8],
        field: crate::errors::ValidationContext,
    ) -> Result<Self, DataGroupValidationError> {
        if value.len() != N {
            return Err(DataGroupValidationError::LengthMismatch {
                field,
                expected: N,
                actual: value.len(),
            });
        }
        let mut out = Box::new([0_u8; N]);
        out.copy_from_slice(value);
        Ok(Self {
            bytes: SecretBox::new(out),
        })
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.bytes.expose_secret_mut()
    }
}

impl<const N: usize> std::fmt::Debug for FixedSecret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FixedSecret([REDACTED])")
    }
}

impl<const N: usize> ExposeSecret<[u8; N]> for FixedSecret<N> {
    fn expose_secret(&self) -> &[u8; N] {
        self.bytes.expose_secret()
    }
}

// Clones enter independent secrecy owners; comparison never short-circuits on key bytes.
impl<const N: usize> Clone for FixedSecret<N> {
    fn clone(&self) -> Self {
        let mut bytes = Box::new([0_u8; N]);
        bytes.copy_from_slice(self.expose_secret());
        Self {
            bytes: SecretBox::new(bytes),
        }
    }
}
impl<const N: usize> PartialEq for FixedSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.expose_secret().ct_eq(other.expose_secret()).into()
    }
}
impl<const N: usize> Eq for FixedSecret<N> {}

pub type FixedSecret16 = FixedSecret<16>;
pub type FixedSecret24 = FixedSecret<24>;
pub type FixedSecret32 = FixedSecret<32>;
pub type FixedSecret8 = FixedSecret<8>;
pub type MrzDate6 = FixedSecret<6>;
// Match the bounded SPKI reader, including DER overhead for 8192-bit RSA.
const ACTIVE_AUTH_PUBLIC_KEY_MAX_LEN: usize = 4096;

#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct ActiveAuthPublicKey {
    len: usize,
    bytes: [u8; ACTIVE_AUTH_PUBLIC_KEY_MAX_LEN],
}

impl ActiveAuthPublicKey {
    pub fn from_slice(
        value: &[u8],
        field: crate::errors::ValidationContext,
    ) -> Result<Self, DataGroupValidationError> {
        if value.is_empty() {
            return Err(DataGroupValidationError::LengthBelowMinimum {
                field,
                minimum: 1,
                actual: 0,
            });
        }
        if value.len() > ACTIVE_AUTH_PUBLIC_KEY_MAX_LEN {
            return Err(DataGroupValidationError::LengthAboveMaximum {
                field,
                maximum: ACTIVE_AUTH_PUBLIC_KEY_MAX_LEN,
                actual: value.len(),
            });
        }

        let mut bytes = zeroize::Zeroizing::new([0_u8; ACTIVE_AUTH_PUBLIC_KEY_MAX_LEN]);
        bytes[..value.len()].copy_from_slice(value);
        Ok(Self {
            len: value.len(),
            bytes: *bytes,
        })
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

impl std::fmt::Debug for ActiveAuthPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActiveAuthPublicKey([REDACTED])")
    }
}

pub fn sensitive_text_from_utf8_limited(
    value: &[u8],
    field: crate::errors::ValidationContext,
    max: usize,
) -> Result<Option<SensitiveText>, DataGroupValidationError> {
    if value.len() > max {
        return Err(DataGroupValidationError::LengthAboveMaximum {
            field,
            maximum: max,
            actual: value.len(),
        });
    }
    match std::str::from_utf8(value) {
        Ok(text) => Ok(Some(SecretString::from(text.to_string()))),
        Err(_) => Ok(None),
    }
}

pub fn sensitive_bytes_from_slice_limited(
    value: &[u8],
    field: crate::errors::ValidationContext,
    max: usize,
) -> Result<SensitiveBytes, DataGroupValidationError> {
    if value.len() > max {
        return Err(DataGroupValidationError::LengthAboveMaximum {
            field,
            maximum: max,
            actual: value.len(),
        });
    }
    Ok(SensitiveBytes::from_vec(value.to_vec()))
}
