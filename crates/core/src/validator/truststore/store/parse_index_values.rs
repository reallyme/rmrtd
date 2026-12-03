// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{
    ErrorReason, IssuerHashSha256, PassportValidationError, SkiBytes, TruststoreArtifactKind,
    TruststoreIndexKind,
};
use std::path::{Component, Path, PathBuf};

pub(super) fn sanitize_index_relative_path(
    path: &Path,
    index: TruststoreIndexKind,
    artifact: TruststoreArtifactKind,
    expected_prefix: &[&str],
) -> Result<PathBuf, PassportValidationError> {
    if path.is_absolute() {
        return Err(PassportValidationError::TruststoreArtifactParse {
            artifact,
            reason: ErrorReason::InvalidInput,
        });
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => normalized.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PassportValidationError::TruststoreArtifactParse {
                    artifact,
                    reason: ErrorReason::InvalidInput,
                });
            }
        }
    }

    let mut expected = PathBuf::new();
    for segment in expected_prefix {
        expected.push(segment);
    }
    if !normalized.starts_with(expected.as_path()) {
        return Err(PassportValidationError::TruststoreIndexParse {
            index,
            reason: ErrorReason::StructuralViolation,
        });
    }

    Ok(normalized)
}

pub(super) fn ski_from_hex(hex_bytes: &[u8]) -> Result<SkiBytes, PassportValidationError> {
    enforce_upper_hex_encoding(hex_bytes, TruststoreIndexKind::DscBySki)?;
    let bytes = hex_to_vec(hex_bytes)?;
    SkiBytes::from_slice(bytes.as_slice()).map_err(|reason| {
        PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason,
        }
    })
}

pub(super) fn issuer_hash_from_hex(
    hex_bytes: &[u8],
) -> Result<IssuerHashSha256, PassportValidationError> {
    enforce_upper_hex_encoding(hex_bytes, TruststoreIndexKind::CrlByIssuer)?;
    let bytes = hex_to_vec(hex_bytes)?;
    IssuerHashSha256::from_slice(bytes.as_slice()).map_err(|reason| {
        PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::CrlByIssuer,
            reason,
        }
    })
}

pub(super) fn hex_to_vec(hex_bytes: &[u8]) -> Result<Vec<u8>, PassportValidationError> {
    if hex_bytes.is_empty() || !hex_bytes.len().is_multiple_of(2) {
        return Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::InvalidLength,
        });
    }
    let mut out = Vec::with_capacity(hex_bytes.len() / 2);
    for chunk in hex_bytes.as_chunks::<2>().0 {
        let high = decode_hex_nibble(chunk[0])?;
        let low = decode_hex_nibble(chunk[1])?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

pub(super) fn decode_hex_nibble(input: u8) -> Result<u8, PassportValidationError> {
    match input {
        b'0'..=b'9' => Ok(input - b'0'),
        b'a'..=b'f' => Ok((input - b'a') + 10),
        b'A'..=b'F' => Ok((input - b'A') + 10),
        _ => Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::InvalidInput,
        }),
    }
}

pub(super) fn enforce_upper_hex_encoding(
    input: &[u8],
    index: TruststoreIndexKind,
) -> Result<(), PassportValidationError> {
    for &byte in input {
        if !(byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)) {
            return Err(PassportValidationError::TruststoreIndexParse {
                index,
                reason: ErrorReason::InvalidInput,
            });
        }
    }
    Ok(())
}
