// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "photo/derive_storage.rs"]
mod storage;
use storage::{build_photo_url, derive_storage_key, is_valid_storage_prefix};
#[path = "photo/generate_random.rs"]
mod randomness;
use randomness::{random_key, random_nonce};
#[cfg(test)]
#[path = "photo/tests/test_photo.rs"]
mod tests;
use crate::errors::{ErrorReason, PassportValidationError};
use crate::memory::{FixedSecret32, MAX_FACE_LEN, SensitiveBytes};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PHOTO_NONCE_LEN: usize = 12;
const PHOTO_TAG_LEN: usize = 16;
const MAX_PHOTO_AAD_LEN: usize = 4 * 1024;
const MAX_STORAGE_PREFIX_LEN: usize = 64;
const MAX_STORAGE_KEY_LEN: usize = 256;
const MAX_PHOTO_URL_LEN: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhotoEncryptionAlgorithm {
    Aes256Gcm,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PhotoCredentialReference {
    photo_url: SensitiveBytes,
    photo_encryption_key: FixedSecret32,
    photo_encryption_alg: PhotoEncryptionAlgorithm,
    photo_nonce: [u8; PHOTO_NONCE_LEN],
    photo_tag: [u8; PHOTO_TAG_LEN],
    photo_plain_hash: [u8; 32],
    photo_cipher_hash: [u8; 32],
}

impl PhotoCredentialReference {
    #[must_use]
    pub fn photo_url(&self) -> Option<&str> {
        std::str::from_utf8(self.photo_url.as_slice()).ok()
    }

    #[must_use]
    pub fn photo_encryption_key(&self) -> &FixedSecret32 {
        &self.photo_encryption_key
    }

    #[must_use]
    pub fn photo_encryption_alg(&self) -> PhotoEncryptionAlgorithm {
        self.photo_encryption_alg
    }

    #[must_use]
    pub fn photo_nonce(&self) -> &[u8; PHOTO_NONCE_LEN] {
        &self.photo_nonce
    }

    #[must_use]
    pub fn photo_tag(&self) -> &[u8; PHOTO_TAG_LEN] {
        &self.photo_tag
    }

    #[must_use]
    pub fn photo_plain_hash(&self) -> &[u8; 32] {
        &self.photo_plain_hash
    }

    #[must_use]
    pub fn photo_cipher_hash(&self) -> &[u8; 32] {
        &self.photo_cipher_hash
    }
}

impl std::fmt::Debug for PhotoCredentialReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhotoCredentialReference")
            .field("photo_url", &"[REDACTED]")
            .field("photo_encryption_key", &"[REDACTED]")
            .field("photo_encryption_alg", &self.photo_encryption_alg)
            .field("photo_nonce", &"[REDACTED]")
            .field("photo_tag", &"[REDACTED]")
            .field("photo_plain_hash", &"[REDACTED]")
            .field("photo_cipher_hash", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PhotoCredentialArtifact {
    pub reference: PhotoCredentialReference,
    pub ciphertext: SensitiveBytes,
}

impl std::fmt::Debug for PhotoCredentialArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhotoCredentialArtifact")
            .field("reference", &self.reference)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl Drop for PhotoCredentialReference {
    fn drop(&mut self) {
        self.photo_url.clear();
        self.photo_encryption_key.zeroize();
        self.photo_nonce.zeroize();
        self.photo_tag.zeroize();
        self.photo_plain_hash.zeroize();
        self.photo_cipher_hash.zeroize();
    }
}

impl Drop for PhotoCredentialArtifact {
    fn drop(&mut self) {
        self.ciphertext.clear();
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VerifiedPhoto {
    plain_hash: [u8; 32],
    cipher_hash: [u8; 32],
    storage_key: SensitiveBytes,
    encryption_nonce: [u8; 12],
}

impl VerifiedPhoto {
    #[must_use]
    pub fn plain_hash(&self) -> &[u8; 32] {
        &self.plain_hash
    }

    #[must_use]
    pub fn cipher_hash(&self) -> &[u8; 32] {
        &self.cipher_hash
    }

    #[must_use]
    pub fn storage_key(&self) -> Option<&str> {
        std::str::from_utf8(self.storage_key.as_slice()).ok()
    }

    #[must_use]
    pub fn encryption_nonce(&self) -> &[u8; 12] {
        &self.encryption_nonce
    }
}

impl std::fmt::Debug for VerifiedPhoto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedPhoto")
            .field("plain_hash", &"[REDACTED]")
            .field("cipher_hash", &"[REDACTED]")
            .field("storage_key", &"[REDACTED]")
            .field("encryption_nonce", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VerifiedPhotoArtifact {
    pub metadata: VerifiedPhoto,
    pub ciphertext: SensitiveBytes,
    pub tag: [u8; PHOTO_TAG_LEN],
}

impl std::fmt::Debug for VerifiedPhotoArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedPhotoArtifact")
            .field("metadata", &self.metadata)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("tag", &"[REDACTED]")
            .finish()
    }
}

/// Encrypt verified DG2 with an internally generated 96-bit nonce.
///
/// Limit the caller-owned key to 2³² encryption invocations across all uses
/// of this random-nonce construction, per NIST SP 800-38D §8.3.
pub fn encrypt_verified_photo_dg2(
    dg2_raw_bytes: &[u8],
    aes256_key: &FixedSecret32,
    aad: &[u8],
    storage_prefix: &str,
) -> Result<VerifiedPhotoArtifact, PassportValidationError> {
    if dg2_raw_bytes.is_empty() || dg2_raw_bytes.len() > MAX_FACE_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::Dg2RawBytes,
            reason: ErrorReason::InvalidLength,
        });
    }
    if storage_prefix.trim().is_empty() {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::InvalidInput,
        });
    }
    if storage_prefix.len() > MAX_STORAGE_PREFIX_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::InvalidLength,
        });
    }
    if !is_valid_storage_prefix(storage_prefix) {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::PolicyViolation,
        });
    }
    if aad.len() > MAX_PHOTO_AAD_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PhotoAad,
            reason: ErrorReason::SizeViolation,
        });
    }

    let nonce_bytes = random_nonce()?;

    let (ciphertext, tag_array) = rmrtd_crypto::aead::encrypt_aes256_gcm_detached(
        aes256_key.expose_secret(),
        &nonce_bytes,
        aad,
        dg2_raw_bytes,
    )?;
    let mut ciphertext = ciphertext;
    let ciphertext = SensitiveBytes::from_vec(std::mem::take(&mut *ciphertext));

    let plain_hash = sha256_array(dg2_raw_bytes);
    let cipher_hash = sha256_array_from_parts(&nonce_bytes, ciphertext.as_slice(), &tag_array);
    let storage_key = derive_storage_key(storage_prefix, &cipher_hash)?;

    Ok(VerifiedPhotoArtifact {
        metadata: VerifiedPhoto {
            plain_hash,
            cipher_hash,
            storage_key: SensitiveBytes::from_vec(storage_key.into_bytes()),
            encryption_nonce: nonce_bytes,
        },
        ciphertext,
        tag: tag_array,
    })
}

pub fn verify_verified_photo_binding(
    dg2_raw_bytes: &[u8],
    nonce: &[u8; PHOTO_NONCE_LEN],
    ciphertext: &[u8],
    tag: &[u8; PHOTO_TAG_LEN],
    expected_plain_hash: &[u8; 32],
    expected_cipher_hash: &[u8; 32],
) -> Result<(), PassportValidationError> {
    if dg2_raw_bytes.is_empty() || dg2_raw_bytes.len() > MAX_FACE_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::Dg2RawBytes,
            reason: ErrorReason::InvalidLength,
        });
    }
    if ciphertext.is_empty() || ciphertext.len() > MAX_FACE_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::Ciphertext,
            reason: ErrorReason::InvalidLength,
        });
    }

    let actual_plain_hash = sha256_array(dg2_raw_bytes);
    if &actual_plain_hash != expected_plain_hash {
        return Err(PassportValidationError::Validation(
            ErrorReason::IntegrityHashMismatch,
        ));
    }

    let actual_cipher_hash = sha256_array_from_parts(nonce, ciphertext, tag);
    if &actual_cipher_hash != expected_cipher_hash {
        return Err(PassportValidationError::Validation(
            ErrorReason::IntegrityHashMismatch,
        ));
    }

    Ok(())
}

/// Encrypt a credential photo using a fresh key and nonce for each artifact.
pub fn encrypt_photo_for_credential(
    photo_plain_bytes: &[u8],
    expected_plain_hash: &[u8; 32],
    aad: &[u8],
    storage_prefix: &str,
    cdn_base_url: &str,
) -> Result<PhotoCredentialArtifact, PassportValidationError> {
    if photo_plain_bytes.is_empty() || photo_plain_bytes.len() > MAX_FACE_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PhotoPlainBytes,
            reason: ErrorReason::InvalidLength,
        });
    }
    if storage_prefix.trim().is_empty() {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::InvalidInput,
        });
    }
    if storage_prefix.len() > MAX_STORAGE_PREFIX_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::InvalidLength,
        });
    }
    if !is_valid_storage_prefix(storage_prefix) {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::PolicyViolation,
        });
    }
    if aad.len() > MAX_PHOTO_AAD_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PhotoAad,
            reason: ErrorReason::SizeViolation,
        });
    }
    if cdn_base_url.trim().is_empty() {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::CdnBaseUrl,
            reason: ErrorReason::InvalidInput,
        });
    }

    let actual_plain_hash = sha256_array(photo_plain_bytes);
    if &actual_plain_hash != expected_plain_hash {
        return Err(PassportValidationError::Validation(
            ErrorReason::IntegrityHashMismatch,
        ));
    }

    let key = random_key()?;
    let nonce = random_nonce()?;
    let (ciphertext, tag) = rmrtd_crypto::aead::encrypt_aes256_gcm_detached(
        key.expose_secret(),
        &nonce,
        aad,
        photo_plain_bytes,
    )?;
    let mut ciphertext = ciphertext;
    let ciphertext = SensitiveBytes::from_vec(std::mem::take(&mut *ciphertext));
    let cipher_hash = sha256_array_from_parts(&nonce, ciphertext.as_slice(), &tag);
    let storage_key = derive_storage_key(storage_prefix, &cipher_hash)?;
    let photo_url = build_photo_url(cdn_base_url, &storage_key)?;

    Ok(PhotoCredentialArtifact {
        reference: PhotoCredentialReference {
            photo_url: SensitiveBytes::from_vec(photo_url.into_bytes()),
            photo_encryption_key: key,
            photo_encryption_alg: PhotoEncryptionAlgorithm::Aes256Gcm,
            photo_nonce: nonce,
            photo_tag: tag,
            photo_plain_hash: actual_plain_hash,
            photo_cipher_hash: cipher_hash,
        },
        ciphertext,
    })
}

fn sha256_array(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

fn sha256_array_from_parts(
    nonce: &[u8; PHOTO_NONCE_LEN],
    ciphertext: &[u8],
    tag: &[u8; PHOTO_TAG_LEN],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(nonce);
    hasher.update(ciphertext);
    hasher.update(tag);
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}
