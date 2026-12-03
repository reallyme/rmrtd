// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{DigestAlgorithm, MAX_PRIMITIVE_BYTES, PrimitiveErrorReason as Reason, digest_parts};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfSuite {
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    Encryption,
    Authentication,
    Password,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesParity {
    Preserve,
    Odd,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedLength {
    Full,
    Truncated16,
}
pub struct SecretBytes {
    bytes: SecretSlice<u8>,
}
impl SecretBytes {
    pub fn from_slice(raw: &[u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_PRIMITIVE_BYTES {
            return Err(Reason::Size);
        }
        let mut protected = super::octets::buffer(raw.len())?;
        protected.resize(raw.len(), 0);
        // Vec-to-Box conversion may resize an overallocated buffer. Establish
        // the final allocation before copying secret bytes into its owner.
        if protected.capacity() != raw.len() {
            return Err(Reason::Allocation);
        }
        let mut bytes = SecretSlice::from(std::mem::take(&mut *protected).into_boxed_slice());
        bytes.expose_secret_mut().copy_from_slice(raw);
        Ok(Self { bytes })
    }
    pub fn expose_secret(&self) -> &[u8] {
        self.bytes.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for SecretBytes {}
impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}
pub struct DerivedKey {
    suite: KdfSuite,
    bytes: SecretBytes,
}
impl DerivedKey {
    pub fn suite(&self) -> KdfSuite {
        self.suite
    }
    pub fn expose_secret(&self) -> &[u8] {
        self.bytes.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for DerivedKey {}
impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedKey([REDACTED])")
    }
}
pub fn key_seed(
    raw: &[u8],
    digest: DigestAlgorithm,
    length: SeedLength,
) -> Result<SecretBytes, Reason> {
    let hash = digest_parts(digest, &[raw])?;
    SecretBytes::from_slice(match length {
        SeedLength::Full => &hash,
        SeedLength::Truncated16 => hash.get(..16).ok_or(Reason::Length)?,
    })
}
pub fn derive_key(
    seed: &SecretBytes,
    nonce: Option<&SecretBytes>,
    suite: KdfSuite,
    purpose: KeyPurpose,
    parity: DesParity,
) -> Result<DerivedKey, Reason> {
    if seed.expose_secret().is_empty() {
        return Err(Reason::Length);
    }
    // ICAO Doc 9303-11 9.7.1 hashes K || optional nonce || the four-octet
    // big-endian counter. Cipher key size selects the digest and truncation.
    let digest = match suite {
        KdfSuite::TripleDes | KdfSuite::Aes128 => DigestAlgorithm::Sha1,
        KdfSuite::Aes192 | KdfSuite::Aes256 => DigestAlgorithm::Sha256,
    };
    let counter = match purpose {
        KeyPurpose::Encryption => 1_u32,
        KeyPurpose::Authentication => 2,
        KeyPurpose::Password => 3,
    }
    .to_be_bytes();
    let nonce = nonce.map_or(&[][..], SecretBytes::expose_secret);
    let hash = digest_parts(digest, &[seed.expose_secret(), nonce, &counter])?;
    let length = match suite {
        KdfSuite::TripleDes | KdfSuite::Aes192 => 24,
        KdfSuite::Aes128 => 16,
        KdfSuite::Aes256 => 32,
    };
    let mut output = super::octets::buffer(length)?;
    if suite == KdfSuite::TripleDes {
        output.extend_from_slice(hash.get(..16).ok_or(Reason::Length)?);
        output.extend_from_slice(hash.get(..8).ok_or(Reason::Length)?);
        if parity == DesParity::Odd {
            for byte in output.iter_mut() {
                let upper = *byte & 0xFE;
                *byte = upper | u8::from(upper.count_ones().is_multiple_of(2));
            }
        }
    } else {
        output.extend_from_slice(hash.get(..length).ok_or(Reason::Length)?);
    }
    Ok(DerivedKey {
        suite,
        bytes: SecretBytes::from_slice(&output)?,
    })
}
