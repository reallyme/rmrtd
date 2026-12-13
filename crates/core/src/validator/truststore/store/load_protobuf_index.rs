// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    TrustIndexes, issuer_hash_from_hex, load_crl_entries, load_dsc_entries, load_revoked_entries,
    ski_from_hex,
};
use crate::errors::{ErrorReason, PassportValidationError, TruststoreIndexKind};
use crate::file_io::{FileReadErrorReason, read_file};
use codec_proto::{MAX_CODEC_PROTO_MESSAGE_BYTES, decode_protobuf};
use rmrtd_proto::TruststoreIndex;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const INDEX_NAME: &str = "index/truststore-v1.pb";
const VERSION: u32 = 1;

pub(super) fn load_at(root: &Path) -> Result<TrustIndexes, PassportValidationError> {
    let path = root.join(INDEX_NAME);
    // Distinguish an absent index from a dangling or unreadable publication file.
    match path.symlink_metadata() {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(PassportValidationError::TruststoreIndexMissing {
                index: TruststoreIndexKind::ProtobufV1,
            });
        }
        Err(_) => return Err(index_error(ErrorReason::ExternalDependencyFailure)),
    }
    let bytes = read_file(&path, MAX_CODEC_PROTO_MESSAGE_BYTES).map_err(|reason| {
        index_error(match reason {
            FileReadErrorReason::Size => ErrorReason::SizeViolation,
            _ => ErrorReason::ExternalDependencyFailure,
        })
    })?;
    let index: TruststoreIndex =
        decode_protobuf(&bytes).map_err(|_| index_error(ErrorReason::ParseFailed))?;
    if index.schema_version != VERSION {
        return Err(index_error(ErrorReason::UnsupportedOperation));
    }

    let dsc = load_dsc_entries(
        root,
        index.document_signers.iter().map(|row| {
            let ski = ski_from_hex(row.subject_key_identifier_hex.as_str().as_bytes())?;
            let paths = row
                .paths
                .iter()
                .map(|path| PathBuf::from(path.relative_path.as_str()))
                .collect();
            Ok((ski, paths))
        }),
    )?;
    let crl = load_crl_entries(
        root,
        index.revocation_lists.iter().map(|row| {
            let issuer = issuer_hash_from_hex(row.issuer_sha256_hex.as_str().as_bytes())?;
            Ok((issuer, PathBuf::from(row.path.as_str())))
        }),
    )?;
    let revoked = load_revoked_entries(
        &crl,
        index.revoked_serials.iter().map(|row| {
            let issuer = issuer_hash_from_hex(row.issuer_sha256_hex.as_str().as_bytes())?;
            Ok((issuer, row))
        }),
    )?;
    Ok((dsc, crl, revoked))
}

fn index_error(reason: ErrorReason) -> PassportValidationError {
    PassportValidationError::TruststoreIndexParse {
        index: TruststoreIndexKind::ProtobufV1,
        reason,
    }
}
