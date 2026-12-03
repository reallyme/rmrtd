// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AA_NONCE_BYTES, AaAlgorithm, AaErrorReason as R, MAX_AA_SIGNATURE_BYTES};
use rmrtd_crypto::primitives::{DigestAlgorithm, SecretBytes};

/// An eight-byte wire challenge. Importing one grants no server authority.
pub struct AaNonce {
    bytes: SecretBytes,
}
impl AaNonce {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, R> {
        if bytes.len() != AA_NONCE_BYTES {
            return Err(R::Length);
        }
        Ok(Self {
            bytes: SecretBytes::from_slice(bytes)?,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        self.bytes.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for AaNonce {}

/// Bounded collected evidence, without signature, issuer or freshness claims.
pub struct AaResponse {
    pub(super) nonce: AaNonce,
    pub(super) signature: SecretBytes,
}
impl AaResponse {
    pub fn new(nonce: &[u8], signature: &[u8]) -> Result<Self, R> {
        if signature.is_empty() || signature.len() > MAX_AA_SIGNATURE_BYTES {
            return Err(R::Length);
        }
        Ok(Self {
            nonce: AaNonce::from_slice(nonce)?,
            signature: SecretBytes::from_slice(signature)?,
        })
    }
    pub fn nonce(&self) -> &AaNonce {
        &self.nonce
    }
    pub fn signature(&self) -> &[u8] {
        self.signature.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for AaResponse {}

/// Cryptographically valid evidence; challenge freshness and issuer trust are absent.
pub struct SignatureVerifiedAa {
    pub(super) nonce: AaNonce,
    pub(super) key_sha256: SecretBytes,
    pub(super) algorithm: AaAlgorithm,
    pub(super) digest: DigestAlgorithm,
}
impl SignatureVerifiedAa {
    pub fn nonce(&self) -> &AaNonce {
        &self.nonce
    }
    pub fn key_sha256(&self) -> &[u8] {
        self.key_sha256.expose_secret()
    }
    pub fn digest(&self) -> DigestAlgorithm {
        self.digest
    }
    pub fn algorithm(&self) -> AaAlgorithm {
        self.algorithm
    }
}
impl zeroize::ZeroizeOnDrop for SignatureVerifiedAa {}
