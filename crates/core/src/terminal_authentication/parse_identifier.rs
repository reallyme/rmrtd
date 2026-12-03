// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::TaErrorReason as R;
use super::key::concat;
use crate::{bac::BacKey, pace::PaceSession};
use rmrtd_crypto::primitives::SecretBytes;

/// Protected identifier derived from access-control evidence. No raw-byte import
/// can substitute a caller-supplied identifier for the BAC/PACE transcript.
///
/// ```compile_fail
/// use rmrtd_core::terminal_authentication::TaChipIdentifier;
/// fn import(raw: &[u8]) { let _: TaChipIdentifier = raw.into(); }
/// ```
pub struct TaChipIdentifier(SecretBytes);
impl TaChipIdentifier {
    pub fn from_bac_key(key: &BacKey) -> Result<Self, R> {
        let number = key.expose_secret_document_number().as_bytes();
        let digit = crate::dg::mrz_info::check_digit(number, false).map_err(|_| R::Binding)?;
        // ICAO 9303-11 7.1.2: preserve MRZ fillers and append its check digit.
        let raw = concat(&[number, &[digit]])?;
        Ok(Self(SecretBytes::from_slice(&raw)?))
    }
    pub fn from_pace(session: &PaceSession) -> Result<Self, R> {
        Ok(Self(SecretBytes::from_slice(session.ta_chip_identifier())?))
    }
    pub fn expose_identifier(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for TaChipIdentifier {}
