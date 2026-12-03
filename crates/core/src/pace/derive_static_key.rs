// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceErrorReason as Reason, PaceKeyReference, PaceKeySpec, PacePasswordPolicy,
    PaceSecretKeyAlgorithm, PaceSecretKeySpec, PaceSuite,
};
use crate::security::infos::Mapping;
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, DesParity, KeyPurpose, SecretBytes, cipher_no_padding, derive_key,
};
use rmrtd_types::SensitiveBytes;

const MAX_NONCE_BYTES: usize = 64;
/// Static password-derived cipher key, distinct from session agreement material.
pub struct PaceStaticKey {
    suite: PaceSuite,
    reference: PaceKeyReference,
    key: SecretBytes,
}
impl PaceStaticKey {
    pub fn derive(
        suite: PaceSuite,
        password: &PaceKeySpec,
        policy: PacePasswordPolicy,
    ) -> Result<Self, Reason> {
        policy.check(password.key_reference())?;
        let seed = SecretBytes::from_slice(password.key())?;
        let key = derive_key(
            &seed,
            None,
            suite.kdf(),
            KeyPurpose::Password,
            DesParity::Odd,
        )?;
        Ok(Self {
            suite,
            reference: password.key_reference(),
            key: SecretBytes::from_slice(key.expose_secret())?,
        })
    }
    /// The pre-derived-key boundary prevents applying the password KDF twice.
    pub fn from_derived(
        suite: PaceSuite,
        key: PaceSecretKeySpec,
        policy: PacePasswordPolicy,
    ) -> Result<Self, Reason> {
        policy.check(key.key_reference())?;
        let legacy = suite.kdf() == rmrtd_crypto::primitives::KdfSuite::TripleDes;
        if (key.algorithm() == PaceSecretKeyAlgorithm::DesEde) != legacy {
            return Err(Reason::Protocol);
        }
        let expanded = if legacy && key.key().len() == 16 {
            super::wire::concatenate(&[key.key(), key.key().get(..8).ok_or(Reason::Length)?])?
        } else {
            super::wire::concatenate(&[key.key()])?
        };
        if expanded.len() != suite.key_len() {
            return Err(Reason::Length);
        }
        Ok(Self {
            suite,
            reference: key.key_reference(),
            key: SecretBytes::from_slice(&expanded)?,
        })
    }
    pub fn suite(&self) -> PaceSuite {
        self.suite
    }
    pub fn key_reference(&self) -> PaceKeyReference {
        self.reference
    }
    pub fn expose_secret(&self) -> &[u8] {
        self.key.expose_secret()
    }
    pub fn decrypt_nonce(&self, encrypted: &[u8]) -> Result<SensitiveBytes, Reason> {
        let block = self.suite.block().bytes();
        if encrypted.is_empty()
            || encrypted.len() > MAX_NONCE_BYTES
            || !encrypted.len().is_multiple_of(block)
            || (self.suite.mapping() == Mapping::Integrated
                && encrypted.len() != self.suite.im_nonce_len())
        {
            return Err(Reason::Length);
        }
        // ICAO 9303-11 4.4.3.3: CBC, zero IV, no padding. Mapping uses
        // the complete decrypted nonce; leading zero octets are significant.
        Ok(cipher_no_padding(
            self.suite.kdf(),
            CipherDirection::Decrypt,
            BlockMode::Cbc,
            &self.key,
            &[0; 16][..block],
            encrypted,
        )?)
    }
}
impl zeroize::ZeroizeOnDrop for PaceStaticKey {}
impl std::fmt::Debug for PaceStaticKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaceStaticKey([REDACTED])")
    }
}
