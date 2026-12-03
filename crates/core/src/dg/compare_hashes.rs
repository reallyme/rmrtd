// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError};

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct DataGroupHash {
    pub id: String,
    pub sod_hash_len: usize,
    pub computed_hash_len: usize,
    pub is_match: bool,
}

pub fn compute_data_group_digest_for_oid(
    digest_oid: &str,
    data_group_bytes: &[u8],
) -> Result<crate::memory::SensitiveBytes, PassportValidationError> {
    match digest_oid {
        "1.3.14.3.2.26" => rmrtd_crypto::protocol_primitives::calc_hash(data_group_bytes, "sha1"),
        "2.16.840.1.101.3.4.2.1" => {
            rmrtd_crypto::protocol_primitives::calc_hash(data_group_bytes, "sha256")
        }
        "2.16.840.1.101.3.4.2.2" => {
            rmrtd_crypto::protocol_primitives::calc_hash(data_group_bytes, "sha384")
        }
        "2.16.840.1.101.3.4.2.3" => {
            rmrtd_crypto::protocol_primitives::calc_hash(data_group_bytes, "sha512")
        }
        "2.16.840.1.101.3.4.2.4" => {
            rmrtd_crypto::protocol_primitives::calc_hash(data_group_bytes, "sha224")
        }
        _ => Err(PassportValidationError::UnsupportedSodDigestAlgorithm(
            ErrorReason::UnsupportedOperation,
        )),
    }
}

pub fn compare_data_group_hash(
    id: impl Into<String>,
    sod_hash: &[u8],
    computed_hash: &[u8],
) -> DataGroupHash {
    DataGroupHash {
        id: id.into(),
        sod_hash_len: sod_hash.len(),
        computed_hash_len: computed_hash.len(),
        is_match: rmrtd_crypto::ct_eq(sod_hash, computed_hash),
    }
}

pub fn compute_and_compare_data_group_hash(
    id: impl Into<String>,
    digest_oid: &str,
    sod_hash: &[u8],
    data_group_bytes: &[u8],
) -> Result<DataGroupHash, PassportValidationError> {
    let computed_hash = compute_data_group_digest_for_oid(digest_oid, data_group_bytes)?;
    Ok(compare_data_group_hash(id, sod_hash, &computed_hash))
}

impl std::fmt::Debug for DataGroupHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataGroupHash([REDACTED])")
    }
}
