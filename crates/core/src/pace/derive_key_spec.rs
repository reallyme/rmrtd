// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::bac::{BacKey, BacKeySpec};
use crate::dg::mrz_info::check_digit;
use crate::errors::ErrorReason;
use rmrtd_crypto::primitives::{DigestAlgorithm, SecretBytes, digest_parts};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_PACE_PASSWORD_BYTES: usize = 64;
const MRZ_SEED_BYTES: usize = 20;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceKeyReference {
    No = 0,
    Mrz = 1,
    Can = 2,
    Pin = 3,
    Puk = 4,
}
impl PaceKeyReference {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::No => "NO",
            Self::Mrz => "MRZ",
            Self::Can => "CAN",
            Self::Pin => "PIN",
            Self::Puk => "PUK",
        }
    }
    pub fn wire(self) -> Result<u8, PaceKeySpecError> {
        match self {
            Self::No => Err(reference_error()),
            Self::Mrz => Ok(1),
            Self::Can => Ok(2),
            Self::Pin => Ok(3),
            Self::Puk => Ok(4),
        }
    }
}
impl TryFrom<u8> for PaceKeyReference {
    type Error = PaceKeySpecError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::No),
            1 => Ok(Self::Mrz),
            2 => Ok(Self::Can),
            3 => Ok(Self::Pin),
            4 => Ok(Self::Puk),
            _ => Err(reference_error()),
        }
    }
}
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PaceKeySpecError {
    #[error("invalid PACE key reference: {0}")]
    InvalidKeyReference(ErrorReason),
    #[error("invalid PACE key material: {0}")]
    InvalidKeyMaterial(ErrorReason),
    #[error("invalid PACE key range: {0}")]
    InvalidKeyRange(ErrorReason),
}
fn reference_error() -> PaceKeySpecError {
    PaceKeySpecError::InvalidKeyReference(ErrorReason::InvalidInput)
}
fn material(reason: ErrorReason) -> PaceKeySpecError {
    PaceKeySpecError::InvalidKeyMaterial(reason)
}
fn protected(bytes: &[u8]) -> Result<SecretBytes, PaceKeySpecError> {
    SecretBytes::from_slice(bytes).map_err(|_| material(ErrorReason::ExternalDependencyFailure))
}
fn assigned_character(byte: u8) -> bool {
    !matches!(byte, 0..=0x1f | 0x7f..=0x9f)
}

/// Encoded password, never a derived cipher key. The MRZ encoding is the full
/// SHA-1 result required by ICAO 9303-11 9.7.3, rather than the BAC seed width.
///
/// ```compile_fail
/// use rmrtd_core::PaceKeySpec;
/// fn duplicate(password: PaceKeySpec) { let _ = password.clone(); }
/// ```
pub struct PaceKeySpec {
    key: SecretBytes,
    key_reference: PaceKeyReference,
}
impl PaceKeySpec {
    /// Import already encoded MRZ hash or ISO/IEC 8859-1 password bytes.
    pub fn new(key: &[u8], key_reference: PaceKeyReference) -> Result<Self, PaceKeySpecError> {
        key_reference.wire()?;
        if key.is_empty()
            || key.len() > MAX_PACE_PASSWORD_BYTES
            || (key_reference == PaceKeyReference::Mrz && key.len() != MRZ_SEED_BYTES)
        {
            return Err(material(ErrorReason::InvalidLength));
        }
        // BSI TR-03110-3 A.2.3 Table 5 and D.2.1.4 prohibit unassigned
        // ISO/IEC 8859-1 character codes for CAN, PIN and PUK strings.
        if key_reference != PaceKeyReference::Mrz && !key.iter().copied().all(assigned_character) {
            return Err(material(ErrorReason::InvalidInput));
        }
        Ok(Self {
            key: protected(key)?,
            key_reference,
        })
    }
    /// Rust text is decoded Unicode; encode each assigned Latin-1 character
    /// once. No normalization, UTF-8 byte substitution or lossy conversion.
    pub fn from_text(
        value: &str,
        key_reference: PaceKeyReference,
    ) -> Result<Self, PaceKeySpecError> {
        if key_reference == PaceKeyReference::Mrz {
            return Err(reference_error());
        }
        if value.is_empty()
            || value.len()
                > MAX_PACE_PASSWORD_BYTES
                    .checked_mul(2)
                    .ok_or(material(ErrorReason::ArithmeticOverflow))?
        {
            return Err(material(ErrorReason::InvalidLength));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(MAX_PACE_PASSWORD_BYTES)
            .map_err(|_| material(ErrorReason::ExternalDependencyFailure))?;
        for character in value.chars() {
            let byte = u8::try_from(u32::from(character))
                .map_err(|_| material(ErrorReason::InvalidInput))?;
            if !assigned_character(byte) {
                return Err(material(ErrorReason::InvalidInput));
            }
            if bytes.len() == MAX_PACE_PASSWORD_BYTES {
                return Err(material(ErrorReason::InvalidLength));
            }
            bytes.push(byte);
        }
        Self::new(&bytes, key_reference)
    }
    pub fn create_mrz_key_from_seed(seed: &[u8]) -> Result<Self, PaceKeySpecError> {
        Self::new(seed, PaceKeyReference::Mrz)
    }
    pub fn create_mrz_key_from_bac_key_spec<T: BacKeySpec>(
        spec: &T,
    ) -> Result<Self, PaceKeySpecError> {
        Self::create_mrz_key(
            spec.document_number(),
            spec.date_of_birth(),
            spec.date_of_expiry(),
        )
    }
    /// Exact MRZ fields; short document numbers are padded to their nine-column
    /// field, while complete extended numbers and their fillers are preserved.
    pub fn create_mrz_key(
        number: &str,
        birth: &str,
        expiry: &str,
    ) -> Result<Self, PaceKeySpecError> {
        let key =
            BacKey::new(number, birth, expiry).map_err(|_| material(ErrorReason::InvalidInput))?;
        Self::mrz(&key)
    }
    pub fn create_mrz_key_from_keyboard(
        number: &str,
        birth: &str,
        expiry: &str,
    ) -> Result<Self, PaceKeySpecError> {
        let key = BacKey::from_keyboard_input(number, birth, expiry)
            .map_err(|_| material(ErrorReason::InvalidInput))?;
        Self::mrz(&key)
    }
    fn mrz(key: &BacKey) -> Result<Self, PaceKeySpecError> {
        let fields = [
            key.expose_secret_document_number(),
            key.expose_secret_date_of_birth(),
            key.expose_secret_date_of_expiry(),
        ];
        let mut checks = Zeroizing::new([0; 3]);
        for (check, field) in checks.iter_mut().zip(fields) {
            *check = check_digit(field.as_bytes(), false)
                .map_err(|_| material(ErrorReason::InvalidInput))?;
        }
        let digest = digest_parts(
            DigestAlgorithm::Sha1,
            &[
                fields[0].as_bytes(),
                &checks[..1],
                fields[1].as_bytes(),
                &checks[1..2],
                fields[2].as_bytes(),
                &checks[2..],
            ],
        )
        .map_err(|_| material(ErrorReason::CryptoOperationFailed))?;
        Self::create_mrz_key_from_seed(&digest)
    }
    pub fn create_can_key(value: &str) -> Result<Self, PaceKeySpecError> {
        Self::from_text(value, PaceKeyReference::Can)
    }
    pub fn create_pin_key(value: &str) -> Result<Self, PaceKeySpecError> {
        Self::from_text(value, PaceKeyReference::Pin)
    }
    pub fn create_puk_key(value: &str) -> Result<Self, PaceKeySpecError> {
        Self::from_text(value, PaceKeyReference::Puk)
    }
    pub fn algorithm(&self) -> &'static str {
        "PACE"
    }
    pub fn key_reference(&self) -> PaceKeyReference {
        self.key_reference
    }
    pub fn key(&self) -> &[u8] {
        self.key.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for PaceKeySpec {}
impl core::fmt::Debug for PaceKeySpec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PaceKeySpec")
            .field("key", &"[REDACTED]")
            .field("reference", &self.key_reference)
            .finish()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceSecretKeyAlgorithm {
    Aes,
    DesEde,
}
impl PaceSecretKeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes => "AES",
            Self::DesEde => "DESede",
        }
    }
}
/// Protected pre-derived cipher key, distinct from encoded password material.
pub struct PaceSecretKeySpec {
    key: SecretBytes,
    algorithm: PaceSecretKeyAlgorithm,
    key_reference: PaceKeyReference,
}
impl PaceSecretKeySpec {
    pub fn new(
        key: &[u8],
        algorithm: PaceSecretKeyAlgorithm,
        key_reference: PaceKeyReference,
    ) -> Result<Self, PaceKeySpecError> {
        key_reference.wire()?;
        let valid = match algorithm {
            PaceSecretKeyAlgorithm::Aes => matches!(key.len(), 16 | 24 | 32),
            PaceSecretKeyAlgorithm::DesEde => {
                key.len() == 16 || (key.len() == 24 && rmrtd_crypto::ct_eq(&key[..8], &key[16..]))
            }
        };
        if !valid {
            return Err(material(ErrorReason::InvalidLength));
        }
        Ok(Self {
            key: protected(key)?,
            algorithm,
            key_reference,
        })
    }
    pub fn new_with_range(
        key: &[u8],
        offset: usize,
        len: usize,
        algorithm: PaceSecretKeyAlgorithm,
        key_reference: PaceKeyReference,
    ) -> Result<Self, PaceKeySpecError> {
        let end = offset
            .checked_add(len)
            .ok_or(PaceKeySpecError::InvalidKeyRange(
                ErrorReason::InvalidLength,
            ))?;
        let bytes = key
            .get(offset..end)
            .ok_or(PaceKeySpecError::InvalidKeyRange(
                ErrorReason::InvalidLength,
            ))?;
        Self::new(bytes, algorithm, key_reference)
    }
    pub fn key_reference(&self) -> PaceKeyReference {
        self.key_reference
    }
    pub fn algorithm(&self) -> PaceSecretKeyAlgorithm {
        self.algorithm
    }
    pub fn key(&self) -> &[u8] {
        self.key.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for PaceSecretKeySpec {}
impl core::fmt::Debug for PaceSecretKeySpec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PaceSecretKeySpec([REDACTED])")
    }
}
