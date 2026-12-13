// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::error::SecureMessagingErrorReason as Reason;
use crate::bac::BacSession;
use rmrtd_crypto::primitives::{
    DesParity, KdfSuite, KeyPurpose, PaddingBlock, SecretBytes, derive_key,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureMessagingSuite {
    Aes128,
    Aes192,
    Aes256,
    TripleDes,
}
impl SecureMessagingSuite {
    pub(super) fn block(self) -> PaddingBlock {
        if self == Self::TripleDes {
            PaddingBlock::Des8
        } else {
            PaddingBlock::Aes16
        }
    }
    pub(super) fn key_bytes(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 | Self::TripleDes => 24,
            Self::Aes256 => 32,
        }
    }
    pub(super) fn kdf(self) -> KdfSuite {
        match self {
            Self::Aes128 => KdfSuite::Aes128,
            Self::Aes192 => KdfSuite::Aes192,
            Self::Aes256 => KdfSuite::Aes256,
            Self::TripleDes => KdfSuite::TripleDes,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureMessagingPolicy {
    ModernOnly,
    AllowTripleDes,
}
impl SecureMessagingPolicy {
    fn check(self, suite: SecureMessagingSuite) -> Result<(), Reason> {
        if suite == SecureMessagingSuite::TripleDes && self != Self::AllowTripleDes {
            return Err(Reason::Policy);
        }
        Ok(())
    }
}
/// No clone/serialization: duplicating channel keys and counters permits reuse.
///
/// ```compile_fail
/// use rmrtd_core::SecureMessagingKeys;
/// fn fork(keys: SecureMessagingKeys) { let _ = keys.clone(); }
/// ```
pub struct SecureMessagingKeys {
    pub(super) suite: SecureMessagingSuite,
    pub(super) encryption: SecretBytes,
    pub(super) authentication: SecretBytes,
    pub(super) counter: Zeroizing<[u8; 16]>,
}
impl SecureMessagingKeys {
    pub fn new(
        suite: SecureMessagingSuite,
        encryption: &[u8],
        authentication: &[u8],
        counter: &[u8],
        policy: SecureMessagingPolicy,
    ) -> Result<Self, Reason> {
        policy.check(suite)?;
        if encryption.len() != suite.key_bytes() || authentication.len() != suite.key_bytes() {
            return Err(Reason::Key);
        }
        if suite == SecureMessagingSuite::TripleDes
            && (!rmrtd_crypto::ct_eq(&encryption[..8], &encryption[16..])
                || !rmrtd_crypto::ct_eq(&authentication[..8], &authentication[16..]))
        {
            return Err(Reason::Key);
        }
        let width = suite.block().bytes();
        if counter.len() != width {
            return Err(Reason::CounterLength);
        }
        let start = 16_usize.checked_sub(width).ok_or(Reason::Arithmetic)?;
        let mut stored = Zeroizing::new([0; 16]);
        stored[start..].copy_from_slice(counter);
        Ok(Self {
            suite,
            encryption: SecretBytes::from_slice(encryption)?,
            authentication: SecretBytes::from_slice(authentication)?,
            counter: stored,
        })
    }
    pub fn from_bac(session: BacSession, policy: SecureMessagingPolicy) -> Result<Self, Reason> {
        Self::new(
            SecureMessagingSuite::TripleDes,
            session.encryption_key(),
            session.authentication_key(),
            session.expose_initial_counter(),
            policy,
        )
    }
    /// Input is authenticated agreement output, never a PACE password or MRZ seed.
    pub fn derive(
        shared_secret: &SecretBytes,
        suite: SecureMessagingSuite,
        policy: SecureMessagingPolicy,
    ) -> Result<Self, Reason> {
        policy.check(suite)?;
        let encryption = derive_key(
            shared_secret,
            None,
            suite.kdf(),
            KeyPurpose::Encryption,
            DesParity::Odd,
        )?;
        let authentication = derive_key(
            shared_secret,
            None,
            suite.kdf(),
            KeyPurpose::Authentication,
            DesParity::Odd,
        )?;
        // ICAO 9303-11 9.7.4 and 9.8.6.3/9.8.7.3: agreement-derived
        // channels start at zero; BAC uses its nonce-derived handoff above.
        Self::new(
            suite,
            encryption.expose_secret(),
            authentication.expose_secret(),
            &Zeroizing::new([0; 16])[..suite.block().bytes()],
            policy,
        )
    }
    pub(super) fn counter_bytes(&self) -> &[u8] {
        if self.suite == SecureMessagingSuite::TripleDes {
            &self.counter[8..]
        } else {
            &self.counter[..]
        }
    }
    pub(super) fn increment(&mut self) -> Result<(), Reason> {
        // ICAO 9303-11 9.8.2 uses the entire unsigned cipher-block width.
        // Refuse wraparound rather than reusing a counter under the same keys.
        if self.suite == SecureMessagingSuite::TripleDes {
            let bytes = Zeroizing::new(
                <[u8; 8]>::try_from(&self.counter[8..]).map_err(|_| Reason::CounterLength)?,
            );
            let next = Zeroizing::new(
                u64::from_be_bytes(*bytes)
                    .checked_add(1)
                    .ok_or(Reason::CounterOverflow)?,
            );
            let encoded = Zeroizing::new(next.to_be_bytes());
            self.counter[8..].copy_from_slice(&encoded[..]);
        } else {
            let next = Zeroizing::new(
                u128::from_be_bytes(*self.counter)
                    .checked_add(1)
                    .ok_or(Reason::CounterOverflow)?,
            );
            let encoded = Zeroizing::new(next.to_be_bytes());
            self.counter.copy_from_slice(&encoded[..]);
        }
        Ok(())
    }
}
impl zeroize::ZeroizeOnDrop for SecureMessagingKeys {}
impl std::fmt::Debug for SecureMessagingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecureMessagingKeys([REDACTED])")
    }
}
