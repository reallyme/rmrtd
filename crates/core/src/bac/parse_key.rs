// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::BacKeyError;
use crate::dg::mrz_info::check_digit;
use crate::errors::ErrorReason;
use crate::memory::SensitiveBytes;
use rmrtd_crypto::primitives::{DigestAlgorithm, SeedLength, key_seed};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

const DOCUMENT_MIN_WIDTH: usize = 9;
const DATE_WIDTH: usize = 6;
/// Local resource cap; complete extended MRZ document numbers are supported.
pub const MAX_BAC_DOCUMENT_NUMBER_BYTES: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacAlgorithm {
    TripleDes,
}
/// MRZ field access and seed derivation for BAC and PACE.
pub trait BacKeySpec {
    fn algorithm(&self) -> &'static str;
    fn key_seed(&self) -> Result<SensitiveBytes, BacKeyError>;
    fn document_number(&self) -> &str;
    fn date_of_birth(&self) -> &str;
    fn date_of_expiry(&self) -> &str;
}
// Each clone owns an independent copy of the MRZ fields and clears it on drop.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct BacKey {
    document_number: SecretString,
    date_of_birth: SecretString,
    date_of_expiry: SecretString,
}
impl BacKey {
    pub fn new(number: &str, birth: &str, expiry: &str) -> Result<Self, BacKeyError> {
        if number.is_empty() || number.len() > MAX_BAC_DOCUMENT_NUMBER_BYTES {
            return Err(BacKeyError::InvalidDocumentNumber(
                ErrorReason::InvalidLength,
            ));
        }
        if !number.bytes().all(mrz_character) || !number.bytes().any(|b| b != b'<') {
            return Err(BacKeyError::InvalidDocumentNumber(
                ErrorReason::InvalidInput,
            ));
        }
        validate_date(birth).map_err(BacKeyError::InvalidDateOfBirth)?;
        validate_date(expiry).map_err(BacKeyError::InvalidDateOfExpiry)?;
        let mut normalized = protected_text(number, number.len().max(DOCUMENT_MIN_WIDTH))?;
        while normalized.len() < DOCUMENT_MIN_WIDTH {
            normalized.push('<');
        }
        Ok(Self {
            document_number: SecretString::from(std::mem::take(&mut *normalized)),
            date_of_birth: secret_text(birth)?,
            date_of_expiry: secret_text(expiry)?,
        })
    }
    /// Opt-in keyboard normalization. Exact MRZ input should use `new`.
    pub fn from_keyboard_input(
        number: &str,
        birth: &str,
        expiry: &str,
    ) -> Result<Self, BacKeyError> {
        if number.len() > MAX_BAC_DOCUMENT_NUMBER_BYTES {
            return Err(BacKeyError::InvalidDocumentNumber(
                ErrorReason::InvalidLength,
            ));
        }
        let trimmed = number.trim_matches([' ', '<']);
        let mut normalized = protected_text("", trimmed.len())?;
        for byte in trimmed.bytes() {
            if byte != b' ' && !mrz_character(byte) {
                return Err(BacKeyError::InvalidDocumentNumber(
                    ErrorReason::InvalidInput,
                ));
            }
            normalized.push(char::from(if byte == b' ' { b'<' } else { byte }));
        }
        Self::new(&normalized, birth, expiry)
    }
    pub fn algorithm(&self) -> &'static str {
        "BAC"
    }
    pub fn algorithm_id(&self) -> BacAlgorithm {
        BacAlgorithm::TripleDes
    }
    pub fn key_seed(&self) -> Result<SensitiveBytes, BacKeyError> {
        // ICAO 9303-11 4.3.2: fields and individual check digits, preserving
        // fillers and the complete extended document number.
        let mut input = Zeroizing::new(Vec::new());
        let size = self
            .document_number
            .expose_secret()
            .len()
            .checked_add(15)
            .ok_or(BacKeyError::DerivationFailed(
                ErrorReason::ArithmeticOverflow,
            ))?;
        input.try_reserve_exact(size).map_err(|_| allocation())?;
        for field in [
            self.document_number.expose_secret(),
            self.date_of_birth.expose_secret(),
            self.date_of_expiry.expose_secret(),
        ] {
            input.extend_from_slice(field.as_bytes());
            input.push(
                check_digit(field.as_bytes(), false)
                    .map_err(|_| BacKeyError::DerivationFailed(ErrorReason::InvalidInput))?,
            );
        }
        let seed = key_seed(&input, DigestAlgorithm::Sha1, SeedLength::Truncated16)
            .map_err(|_| BacKeyError::DerivationFailed(ErrorReason::CryptoOperationFailed))?;
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(seed.expose_secret().len())
            .map_err(|_| allocation())?;
        output.extend_from_slice(seed.expose_secret());
        Ok(SensitiveBytes::from_vec(std::mem::take(&mut *output)))
    }
    pub fn expose_secret_document_number(&self) -> &str {
        self.document_number.expose_secret()
    }
    pub fn expose_secret_date_of_birth(&self) -> &str {
        self.date_of_birth.expose_secret()
    }
    pub fn expose_secret_date_of_expiry(&self) -> &str {
        self.date_of_expiry.expose_secret()
    }
}
fn allocation() -> BacKeyError {
    BacKeyError::DerivationFailed(ErrorReason::ExternalDependencyFailure)
}
fn protected_text(raw: &str, size: usize) -> Result<Zeroizing<String>, BacKeyError> {
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(size).map_err(|_| allocation())?;
    text.push_str(raw);
    Ok(text)
}
fn secret_text(raw: &str) -> Result<SecretString, BacKeyError> {
    let mut text = protected_text(raw, raw.len())?;
    Ok(SecretString::from(std::mem::take(&mut *text)))
}
fn mrz_character(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'<'
}
fn validate_date(raw: &str) -> Result<(), ErrorReason> {
    if raw.len() != DATE_WIDTH {
        return Err(ErrorReason::InvalidLength);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit() || b == b'<') {
        return Err(ErrorReason::InvalidInput);
    }
    Ok(())
}
impl BacKeySpec for BacKey {
    fn algorithm(&self) -> &'static str {
        self.algorithm()
    }
    fn key_seed(&self) -> Result<SensitiveBytes, BacKeyError> {
        self.key_seed()
    }
    fn document_number(&self) -> &str {
        self.expose_secret_document_number()
    }
    fn date_of_birth(&self) -> &str {
        self.expose_secret_date_of_birth()
    }
    fn date_of_expiry(&self) -> &str {
        self.expose_secret_date_of_expiry()
    }
}
impl std::fmt::Debug for BacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BacKey([REDACTED])")
    }
}
impl PartialEq for BacKey {
    fn eq(&self, other: &Self) -> bool {
        rmrtd_crypto::ct_eq(
            self.document_number.expose_secret().as_bytes(),
            other.document_number.expose_secret().as_bytes(),
        ) & rmrtd_crypto::ct_eq(
            self.date_of_birth.expose_secret().as_bytes(),
            other.date_of_birth.expose_secret().as_bytes(),
        ) & rmrtd_crypto::ct_eq(
            self.date_of_expiry.expose_secret().as_bytes(),
            other.date_of_expiry.expose_secret().as_bytes(),
        )
    }
}
impl Eq for BacKey {}
