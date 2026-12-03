// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    PhotoEncryptionAlgorithm, encrypt_photo_for_credential, encrypt_verified_photo_dg2,
    verify_verified_photo_binding,
};
use crate::errors::{ErrorReason, PassportValidationError};
use crate::memory::FixedSecret32;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};

#[test]
fn encrypts_and_verifies_dg2_binding() -> Result<(), PassportValidationError> {
    let key = FixedSecret32::from_slice(&[7_u8; 32], crate::errors::ValidationContext::TestKey)
        .map_err(|_| PassportValidationError::Validation(ErrorReason::InvalidLength))?;
    let dg2 = vec![0x01_u8; 2048];
    let artifact = encrypt_verified_photo_dg2(&dg2, &key, b"session-aad", "photo")?;

    verify_verified_photo_binding(
        &dg2,
        artifact.metadata.encryption_nonce(),
        artifact.ciphertext.as_slice(),
        &artifact.tag,
        artifact.metadata.plain_hash(),
        artifact.metadata.cipher_hash(),
    )?;
    assert!(
        artifact
            .metadata
            .storage_key()
            .is_some_and(|key| key.starts_with("photo/"))
    );
    Ok(())
}

#[test]
fn rejects_tampered_cipher_binding() -> Result<(), PassportValidationError> {
    let key = FixedSecret32::from_slice(&[3_u8; 32], crate::errors::ValidationContext::TestKey)
        .map_err(|_| PassportValidationError::Validation(ErrorReason::InvalidLength))?;
    let dg2 = vec![0xAB_u8; 4096];
    let artifact = encrypt_verified_photo_dg2(&dg2, &key, b"aad", "photo")?;
    let mut tampered = artifact.ciphertext.to_vec();
    if let Some(first) = tampered.first_mut() {
        *first ^= 0xFF;
    }
    let result = verify_verified_photo_binding(
        &dg2,
        artifact.metadata.encryption_nonce(),
        tampered.as_slice(),
        &artifact.tag,
        artifact.metadata.plain_hash(),
        artifact.metadata.cipher_hash(),
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::Validation(
            ErrorReason::IntegrityHashMismatch
        ))
    ));
    Ok(())
}

#[test]
fn builds_photo_credential_artifact_with_server_encryption() -> Result<(), PassportValidationError>
{
    let photo = vec![0x42_u8; 4096];
    let mut plain_hash = [0_u8; 32];
    plain_hash.copy_from_slice(Sha256::digest(&photo).as_slice());

    let artifact = encrypt_photo_for_credential(
        &photo,
        &plain_hash,
        b"credential-aad",
        "photo",
        "https://cdn.example.com",
    )?;

    assert_eq!(
        artifact.reference.photo_encryption_alg(),
        PhotoEncryptionAlgorithm::Aes256Gcm
    );
    assert!(
        artifact
            .reference
            .photo_url()
            .is_some_and(|url| url.starts_with("https://cdn.example.com/photo/"))
    );
    let second = encrypt_photo_for_credential(
        &photo,
        &plain_hash,
        b"credential-aad",
        "photo",
        "https://cdn.example.com",
    )?;
    assert!(
        artifact.reference.photo_encryption_key().expose_secret()
            != second.reference.photo_encryption_key().expose_secret()
    );
    assert!(artifact.reference.photo_nonce() != second.reference.photo_nonce());
    verify_verified_photo_binding(
        &photo,
        artifact.reference.photo_nonce(),
        artifact.ciphertext.as_slice(),
        artifact.reference.photo_tag(),
        artifact.reference.photo_plain_hash(),
        artifact.reference.photo_cipher_hash(),
    )?;
    assert_eq!(artifact.reference.photo_plain_hash(), &plain_hash);
    assert!(!artifact.ciphertext.is_empty());
    Ok(())
}

#[test]
fn rejects_photo_credential_artifact_when_plain_hash_mismatch()
-> Result<(), PassportValidationError> {
    let photo = vec![0x24_u8; 2048];
    let mismatch_hash = [0_u8; 32];

    let result = encrypt_photo_for_credential(
        &photo,
        &mismatch_hash,
        b"aad",
        "photo",
        "https://cdn.example.com",
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::Validation(
            ErrorReason::IntegrityHashMismatch
        ))
    ));
    Ok(())
}

#[test]
fn rejects_non_https_cdn_url_by_policy() -> Result<(), PassportValidationError> {
    let photo = vec![0x13_u8; 1024];
    let mut plain_hash = [0_u8; 32];
    plain_hash.copy_from_slice(Sha256::digest(&photo).as_slice());
    let result = encrypt_photo_for_credential(
        &photo,
        &plain_hash,
        b"aad",
        "photo",
        "http://cdn.example.com",
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::CdnBaseUrl,
            reason: ErrorReason::PolicyViolation
        })
    ));
    Ok(())
}

#[test]
fn rejects_oversized_photo_aad() -> Result<(), PassportValidationError> {
    let photo = vec![0x99_u8; 1024];
    let mut plain_hash = [0_u8; 32];
    plain_hash.copy_from_slice(Sha256::digest(&photo).as_slice());
    let oversized_aad = vec![0_u8; super::MAX_PHOTO_AAD_LEN + 1];
    let result = encrypt_photo_for_credential(
        &photo,
        &plain_hash,
        oversized_aad.as_slice(),
        "photo",
        "https://cdn.example.com",
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PhotoAad,
            reason: ErrorReason::SizeViolation
        })
    ));
    Ok(())
}

#[test]
fn rejects_invalid_storage_prefix_by_policy() -> Result<(), PassportValidationError> {
    let photo = vec![0x77_u8; 2048];
    let mut plain_hash = [0_u8; 32];
    plain_hash.copy_from_slice(Sha256::digest(&photo).as_slice());
    let result = encrypt_photo_for_credential(
        &photo,
        &plain_hash,
        b"aad",
        "photo/..//evil",
        "https://cdn.example.com",
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StoragePrefix,
            reason: ErrorReason::PolicyViolation
        })
    ));
    Ok(())
}
