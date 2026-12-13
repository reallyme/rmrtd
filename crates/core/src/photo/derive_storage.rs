// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MAX_PHOTO_URL_LEN, MAX_STORAGE_KEY_LEN};
use crate::errors::{ErrorReason, PassportValidationError};

pub(super) fn derive_storage_key(
    prefix: &str,
    cipher_hash: &[u8; 32],
) -> Result<String, PassportValidationError> {
    let normalized = prefix.trim_matches('/');
    let capacity = cipher_hash
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(normalized.len()))
        .ok_or(PassportValidationError::Validation(
            ErrorReason::ArithmeticOverflow,
        ))?;
    if capacity > MAX_STORAGE_KEY_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StorageKey,
            reason: ErrorReason::SizeViolation,
        });
    }
    let mut key = String::with_capacity(capacity);
    key.push_str(normalized);
    key.push('/');
    for byte in cipher_hash {
        use std::fmt::Write as _;
        let _ = write!(&mut key, "{byte:02x}");
    }
    if key.len() > MAX_STORAGE_KEY_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::StorageKey,
            reason: ErrorReason::SizeViolation,
        });
    }
    Ok(key)
}

pub(super) fn build_photo_url(
    cdn_base_url: &str,
    storage_key: &str,
) -> Result<String, PassportValidationError> {
    let normalized = cdn_base_url.trim().trim_end_matches('/');
    if normalized.is_empty() {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::CdnBaseUrl,
            reason: ErrorReason::InvalidInput,
        });
    }
    if !normalized.starts_with("https://") {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::CdnBaseUrl,
            reason: ErrorReason::PolicyViolation,
        });
    }
    if normalized
        .as_bytes()
        .iter()
        .any(|byte| byte.is_ascii_whitespace())
    {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::CdnBaseUrl,
            reason: ErrorReason::InvalidInput,
        });
    }
    let capacity = normalized
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(storage_key.len()))
        .ok_or(PassportValidationError::Validation(
            ErrorReason::ArithmeticOverflow,
        ))?;
    if capacity > MAX_PHOTO_URL_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PhotoUrl,
            reason: ErrorReason::SizeViolation,
        });
    }
    let mut url = String::with_capacity(capacity);
    url.push_str(normalized);
    url.push('/');
    url.push_str(storage_key.trim_start_matches('/'));
    if url.len() > MAX_PHOTO_URL_LEN {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PhotoUrl,
            reason: ErrorReason::SizeViolation,
        });
    }
    Ok(url)
}

pub(super) fn is_valid_storage_prefix(prefix: &str) -> bool {
    let normalized = prefix.trim_matches('/');
    if normalized.is_empty() {
        return false;
    }
    normalized
        .as_bytes()
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_'))
}
