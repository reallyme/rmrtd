// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use zeroize::{Zeroize, ZeroizeOnDrop};

// Cloning creates an independent owner with the same erasure and redaction contract.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Default)]
pub struct SensitiveBytes {
    bytes: Vec<u8>,
}

impl SensitiveBytes {
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    pub fn clear(&mut self) {
        self.bytes.zeroize();
        self.bytes.clear();
    }
}

impl std::fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SensitiveBytes")
            .field("len", &self.bytes.len())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl AsRef<[u8]> for SensitiveBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::ops::Deref for SensitiveBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl PartialEq for SensitiveBytes {
    fn eq(&self, other: &Self) -> bool {
        crypto_constant_time::ct_eq(self.as_slice(), other.as_slice())
    }
}
impl Eq for SensitiveBytes {}
impl PartialEq<Vec<u8>> for SensitiveBytes {
    fn eq(&self, other: &Vec<u8>) -> bool {
        crypto_constant_time::ct_eq(self.as_slice(), other.as_slice())
    }
}
impl PartialEq<SensitiveBytes> for Vec<u8> {
    fn eq(&self, other: &SensitiveBytes) -> bool {
        crypto_constant_time::ct_eq(self.as_slice(), other.as_slice())
    }
}
