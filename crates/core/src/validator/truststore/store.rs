// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "store/parse_index_values.rs"]
mod index_values;
#[path = "store/load_protobuf_index.rs"]
mod proto_index;
use crate::errors::{
    ErrorReason, IssuerHashSha256, PassportValidationError, SerialBytes, SkiBytes, TrustStorePath,
    TruststoreArtifactKind, TruststoreIndexKind,
};
use crate::file_io::{MAX_TRUST_ARTIFACT_BYTES, read_file};
use crate::sod::trust_store::CscaTrustStore;
use crate::validator::truststore::crl::{
    CrlByIssuerIndex, RevokedSerialIndex, crl_entry_from_der, revoked_serials_from_crl_der,
};
use crate::validator::truststore::dsc::{DscBySkiIndex, DscEntry, dsc_entry_from_der};
use crate::validator::truststore::serial::serial_bytes_from_hex;
use index_values::{issuer_hash_from_hex, sanitize_index_relative_path, ski_from_hex};
use rmrtd_proto::RevokedSerialIndex as RevokedSerialRecord;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Parsed ICAO certificate, CRL, and index artifacts.
/// Callers supply the trusted publication directory.
pub struct IcaoTruststore {
    pub csca_trust_store: CscaTrustStore,
    pub dsc_by_ski: DscBySkiIndex,
    pub crl_by_issuer: CrlByIssuerIndex,
    pub revoked_by_issuer: RevokedSerialIndex,
}

/// Loads truststore artifact files from a local directory into typed in-memory
/// structures for verification/conformance logic.
///
/// The loader accepts an active `current` publication or a publication directory. It validates path safety and index/file
/// consistency but does not perform artifact release-policy checks.
/// A v1 protobuf index is required.
pub fn load_icao_truststore(base_dir: &Path) -> Result<IcaoTruststore, PassportValidationError> {
    let publication = resolve_publication(base_dir)?;
    load_publication(&publication)
}

const MASTER_LIST_NAME: &str = "masterList.pem";

fn resolve_publication(base_dir: &Path) -> Result<PathBuf, PassportValidationError> {
    let current = base_dir.join("current");
    let chosen = match current.symlink_metadata() {
        Ok(_) => current,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => base_dir.join("."),
        Err(_) => return Err(master_list_io_error()),
    };
    // Resolve the directory once so concurrent updates cannot mix files from
    // different publications.
    chosen.canonicalize().map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => missing_master_list(&chosen.join(MASTER_LIST_NAME)),
        _ => master_list_io_error(),
    })
}

fn load_publication(publication: &Path) -> Result<IcaoTruststore, PassportValidationError> {
    let master_list = publication.join(MASTER_LIST_NAME);
    if !master_list
        .try_exists()
        .map_err(|_| master_list_io_error())?
    {
        return Err(missing_master_list(&master_list));
    }
    let csca_trust_store = CscaTrustStore::load_from_pem_file(&master_list)?;
    let (dsc_by_ski, crl_by_issuer, revoked_by_issuer) = proto_index::load_at(publication)?;
    let csca_trust_store = csca_trust_store.with_der_crls(
        crl_by_issuer
            .by_issuer
            .values()
            .map(|crl| crl.der.as_slice()),
    )?;
    Ok(IcaoTruststore {
        csca_trust_store,
        dsc_by_ski,
        crl_by_issuer,
        revoked_by_issuer,
    })
}

type TrustIndexes = (DscBySkiIndex, CrlByIssuerIndex, RevokedSerialIndex);
type IndexEntry<T> = Result<T, PassportValidationError>;

fn missing_master_list(path: &Path) -> PassportValidationError {
    PassportValidationError::TruststoreArtifactMissing {
        artifact: TruststoreArtifactKind::MasterListPem,
        path: TrustStorePath::from_path(path),
    }
}

fn master_list_io_error() -> PassportValidationError {
    PassportValidationError::TruststoreArtifactParse {
        artifact: TruststoreArtifactKind::MasterListPem,
        reason: ErrorReason::ExternalDependencyFailure,
    }
}

fn load_dsc_entries(
    index_root: &Path,
    entries: impl IntoIterator<Item = IndexEntry<(SkiBytes, Vec<PathBuf>)>>,
) -> Result<DscBySkiIndex, PassportValidationError> {
    let mut by_ski = BTreeMap::new();
    for entry in entries {
        let (ski, dsc_paths) = entry?;
        let mut selected: Option<DscEntry> = None;

        for rel_path in dsc_paths {
            let safe_rel_path = sanitize_index_relative_path(
                rel_path.as_path(),
                TruststoreIndexKind::DscBySki,
                TruststoreArtifactKind::DscDer,
                &["dsc", "by_ski"],
            )?;
            let full_path = index_root.join(safe_rel_path.as_path());
            let der = read_der_certificate(full_path.as_path())?;
            let entry = dsc_entry_from_der(der.as_slice())?;
            if entry.ski != ski {
                return Err(PassportValidationError::TruststoreArtifactParse {
                    artifact: TruststoreArtifactKind::DscDer,
                    reason: ErrorReason::IntegrityHashMismatch,
                });
            }
            selected = merge_dsc_for_ski(selected, entry)?;
        }

        let entry = selected.ok_or(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::MissingData,
        })?;
        if by_ski.insert(ski, entry).is_some() {
            return Err(duplicate_index_key(TruststoreIndexKind::DscBySki));
        }
    }
    Ok(DscBySkiIndex { by_ski })
}

fn load_crl_entries(
    index_root: &Path,
    entries: impl IntoIterator<Item = IndexEntry<(IssuerHashSha256, PathBuf)>>,
) -> Result<CrlByIssuerIndex, PassportValidationError> {
    let mut by_issuer = BTreeMap::new();
    for entry in entries {
        let (issuer, rel_path) = entry?;
        let safe_rel_path = sanitize_index_relative_path(
            rel_path.as_path(),
            TruststoreIndexKind::CrlByIssuer,
            TruststoreArtifactKind::CrlDer,
            &["crl", "by_issuer"],
        )?;
        let full_path = index_root.join(safe_rel_path.as_path());
        let der = read_der_crl(full_path.as_path())?;
        let entry = crl_entry_from_der(der.as_slice())?;
        if entry.issuer_hash != issuer {
            return Err(PassportValidationError::TruststoreArtifactParse {
                artifact: TruststoreArtifactKind::CrlDer,
                reason: ErrorReason::IntegrityHashMismatch,
            });
        }
        if by_issuer.insert(entry.issuer_hash, entry).is_some() {
            return Err(duplicate_index_key(TruststoreIndexKind::CrlByIssuer));
        }
    }
    Ok(CrlByIssuerIndex { by_issuer })
}

fn load_revoked_entries<'a>(
    crl_by_issuer: &CrlByIssuerIndex,
    entries: impl IntoIterator<Item = IndexEntry<(IssuerHashSha256, &'a RevokedSerialRecord)>>,
) -> Result<RevokedSerialIndex, PassportValidationError> {
    let mut by_issuer = BTreeMap::new();
    for entry in entries {
        let (issuer, record) = entry?;
        let Some(crl) = crl_by_issuer.by_issuer.get(&issuer) else {
            return Err(PassportValidationError::TruststoreIndexParse {
                index: TruststoreIndexKind::CrlRevokedByIssuer,
                reason: ErrorReason::StructuralViolation,
            });
        };
        let revoked = record
            .serials
            .iter()
            .map(|serial| serial_bytes_from_hex(serial.hex.as_str().as_bytes()))
            .collect::<Result<BTreeSet<SerialBytes>, _>>()?;
        // Preserve historical serials while requiring every revocation in the
        // selected CRL to be present in the supplied index.
        if !revoked_serials_from_crl_der(&crl.der)?.is_subset(&revoked) {
            return Err(PassportValidationError::TruststoreIndexParse {
                index: TruststoreIndexKind::ProtobufV1,
                reason: ErrorReason::IntegrityHashMismatch,
            });
        }
        if by_issuer.insert(issuer, revoked).is_some() {
            return Err(duplicate_index_key(TruststoreIndexKind::CrlRevokedByIssuer));
        }
    }

    // If revoked index is incomplete, derive from CRL payloads in memory.
    for (issuer, crl_entry) in &crl_by_issuer.by_issuer {
        if !by_issuer.contains_key(issuer) {
            let derived = revoked_serials_from_crl_der(crl_entry.der.as_slice())?;
            let _ = by_issuer.insert(*issuer, derived);
        }
    }

    Ok(RevokedSerialIndex { by_issuer })
}

fn duplicate_index_key(index: TruststoreIndexKind) -> PassportValidationError {
    PassportValidationError::TruststoreIndexParse {
        index,
        reason: ErrorReason::StructuralViolation,
    }
}

fn merge_dsc_for_ski(
    current: Option<DscEntry>,
    next: DscEntry,
) -> Result<Option<DscEntry>, PassportValidationError> {
    match current {
        None => Ok(Some(next)),
        Some(existing) => {
            if existing.fingerprint == next.fingerprint {
                return Ok(Some(existing));
            }
            Err(PassportValidationError::TruststoreIndexParse {
                index: TruststoreIndexKind::DscBySki,
                reason: ErrorReason::StructuralViolation,
            })
        }
    }
}

fn read_der_certificate(path: &Path) -> Result<Vec<u8>, PassportValidationError> {
    let mut bytes = read_file(path, MAX_TRUST_ARTIFACT_BYTES).map_err(|_| {
        PassportValidationError::TruststoreArtifactMissing {
            artifact: TruststoreArtifactKind::DscDer,
            path: TrustStorePath::from_path(path),
        }
    })?;
    if let Ok(pem_blocks) = pem::parse_many(bytes.as_slice()) {
        let protected: Vec<_> = pem_blocks
            .into_iter()
            .map(|block| {
                let accepted = block.tag() == "CERTIFICATE";
                (accepted, zeroize::Zeroizing::new(block.into_contents()))
            })
            .collect();
        for (accepted, mut contents) in protected {
            if accepted {
                return Ok(std::mem::take(&mut *contents));
            }
        }
    }
    Ok(std::mem::take(&mut *bytes))
}

fn read_der_crl(path: &Path) -> Result<Vec<u8>, PassportValidationError> {
    let mut bytes = read_file(path, MAX_TRUST_ARTIFACT_BYTES).map_err(|_| {
        PassportValidationError::TruststoreArtifactMissing {
            artifact: TruststoreArtifactKind::CrlDer,
            path: TrustStorePath::from_path(path),
        }
    })?;
    if let Ok(pem_blocks) = pem::parse_many(bytes.as_slice()) {
        let protected: Vec<_> = pem_blocks
            .into_iter()
            .map(|block| {
                let accepted = block.tag() == "X509 CRL" || block.tag() == "CRL";
                (accepted, zeroize::Zeroizing::new(block.into_contents()))
            })
            .collect();
        for (accepted, mut contents) in protected {
            if accepted {
                return Ok(std::mem::take(&mut *contents));
            }
        }
    }
    Ok(std::mem::take(&mut *bytes))
}
