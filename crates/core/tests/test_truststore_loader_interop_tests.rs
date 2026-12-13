// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rcgen::{CertificateParams, KeyPair, SerialNumber};
use rmrtd_core::errors::{ErrorReason, TruststoreArtifactKind};
use rmrtd_core::{
    PassportValidationError, SkiBytes, TruststoreIndexKind, extract_ski_from_certificate_der,
    load_icao_truststore,
};
use rmrtd_proto::{ArtifactPath, DocumentSignerIndex, TruststoreIndex};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const SAMPLE_FIXTURE_ROOT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/synthetic_truststore"
);

#[test]
fn loads_current_layout_from_synthetic_fixture() -> Result<(), PassportValidationError> {
    let store = load_icao_truststore(Path::new(SAMPLE_FIXTURE_ROOT))?;

    assert_eq!(store.dsc_by_ski.by_ski.len(), 1);
    assert_eq!(store.crl_by_issuer.by_issuer.len(), 1);
    assert_eq!(store.revoked_by_issuer.by_issuer.len(), 1);

    let expected_ski = ski_from_upper_hex(b"F65922C1E8ED3D7F5CD286EC3D5401765D7A8FF8")?;
    let dsc = store.dsc_by_ski.by_ski.get(&expected_ski).ok_or(
        PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::MissingData,
        },
    )?;
    assert_eq!(
        dsc.issuer_hash.to_string(),
        "5FBEC4B5729F4B3BBA75B099A14A0CD6B4F173AAE03596A957D84187A8EAD509"
    );
    assert_eq!(
        store
            .crl_by_issuer
            .by_issuer
            .get(&dsc.issuer_hash)
            .map(|entry| entry.der.as_slice()),
        Some(include_bytes!("../../../vectors/cms/crl_good.der").as_slice())
    );
    assert_eq!(
        store
            .revoked_by_issuer
            .by_issuer
            .get(&dsc.issuer_hash)
            .map(std::collections::BTreeSet::len),
        Some(0)
    );

    let sod = rmrtd_core::dg::encoding::encode_lds_envelope(
        0x77,
        include_bytes!("../../../vectors/cms/sod_rsa_sha256.der"),
    )
    .map_err(|_| {
        PassportValidationError::SignedSecurityObject(rmrtd_core::errors::CmsErrorReason::Der)
    })?;
    let report =
        rmrtd_core::check_document_signing_certificate_revocation_for_sod_with_trust_store_at(
            &sod,
            &store.csca_trust_store,
            1_783_036_800,
        )?;
    assert_eq!(
        report.revocation_status,
        rmrtd_core::errors::RevocationStatus::NotRevoked
    );
    assert!(report.crl_used);
    Ok(())
}

#[test]
fn rejects_unsupported_version_and_truncated_index() -> Result<(), PassportValidationError> {
    let temp = copy_fixture_tree()?;
    let root = temp.path();
    let mut index = protobuf_index()?;
    index.schema_version = 2;
    write_protobuf_index(root, &index)?;
    assert!(matches!(
        load_icao_truststore(root),
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::ProtobufV1,
            reason: ErrorReason::UnsupportedOperation,
        })
    ));

    fs::write(root.join("current/index/truststore-v1.pb"), [0x08, 0x80]).map_err(|_| io_error())?;
    assert!(matches!(
        load_icao_truststore(root),
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::ProtobufV1,
            reason: ErrorReason::ParseFailed,
        })
    ));
    Ok(())
}

#[test]
fn duplicate_protobuf_key_is_rejected() -> Result<(), PassportValidationError> {
    let temp = copy_fixture_tree()?;
    let mut index = protobuf_index()?;
    if let Some(row) = index.document_signers.first().cloned() {
        index.document_signers.push(row);
    }
    write_protobuf_index(temp.path(), &index)?;
    assert!(matches!(
        load_icao_truststore(temp.path()),
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::StructuralViolation,
        })
    ));
    Ok(())
}

#[test]
fn protobuf_crl_key_must_match_the_der_issuer() -> Result<(), PassportValidationError> {
    let temp = copy_fixture_tree()?;
    let mut index = protobuf_index()?;
    let mut crl = index
        .revocation_lists
        .first()
        .cloned()
        .ok_or_else(io_error)?;
    crl.issuer_sha256_hex = "00".repeat(32).into();
    index.revocation_lists = vec![crl].into();
    write_protobuf_index(temp.path(), &index)?;
    assert!(matches!(
        load_icao_truststore(temp.path()),
        Err(PassportValidationError::TruststoreArtifactParse {
            artifact: TruststoreArtifactKind::CrlDer,
            reason: ErrorReason::IntegrityHashMismatch,
        })
    ));
    Ok(())
}

#[test]
fn protobuf_revocation_index_cannot_remove_a_serial_from_the_crl()
-> Result<(), PassportValidationError> {
    let temp = copy_fixture_tree()?;
    let root = temp.path();
    let index = protobuf_index()?;
    let crl = index.revocation_lists.first().ok_or_else(io_error)?;
    fs::write(
        root.join("current").join(crl.path.as_str()),
        include_bytes!("../../../vectors/cms/crl_revoked.der"),
    )
    .map_err(|_| io_error())?;
    write_protobuf_index(root, &index)?;
    assert!(matches!(
        load_icao_truststore(root),
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::ProtobufV1,
            reason: ErrorReason::IntegrityHashMismatch,
        })
    ));
    Ok(())
}

#[test]
fn loads_publication_directory_and_pins_the_active_index() -> Result<(), PassportValidationError> {
    let temp = TempDir::new().map_err(|_| io_error())?;
    let fixture = Path::new(SAMPLE_FIXTURE_ROOT).join("current");
    copy_dir_recursive(&fixture, temp.path())?;
    assert_eq!(
        load_icao_truststore(temp.path())?.dsc_by_ski.by_ski.len(),
        1
    );

    let active = temp.path().join("current");
    fs::create_dir(&active).map_err(|_| io_error())?;
    fs::copy(
        fixture.join("masterList.pem"),
        active.join("masterList.pem"),
    )
    .map_err(|_| io_error())?;
    assert!(matches!(
        load_icao_truststore(temp.path()),
        Err(PassportValidationError::TruststoreIndexMissing {
            index: TruststoreIndexKind::ProtobufV1,
        })
    ));
    Ok(())
}

fn protobuf_index() -> Result<TruststoreIndex, PassportValidationError> {
    codec_proto::decode_protobuf(include_bytes!(
        "fixtures/synthetic_truststore/current/index/truststore-v1.pb"
    ))
    .map_err(|_| io_error())
}

fn write_protobuf_index(
    root: &Path,
    index: &rmrtd_proto::TruststoreIndex,
) -> Result<(), PassportValidationError> {
    let encoded = codec_proto::encode_protobuf(index).map_err(|_| io_error())?;
    fs::write(root.join("current/index/truststore-v1.pb"), &*encoded).map_err(|_| io_error())
}

#[test]
fn multi_entry_ski_array_with_same_fingerprint_deduplicates() -> Result<(), PassportValidationError>
{
    let temp_dir = copy_fixture_tree()?;
    let base = temp_dir.path();

    let cert = generate_self_signed_certificate_with_keypair(1)?;
    let cert_path = base.join("current/dsc/by_ski/DEDUP_SAME.pem");
    fs::write(cert_path.as_path(), cert.as_slice()).map_err(|_| io_error())?;

    let ski = extract_ski_from_certificate_der(cert.as_slice())?;
    write_signer_index(
        base,
        &ski,
        &["dsc/by_ski/DEDUP_SAME.pem", "dsc/by_ski/DEDUP_SAME.pem"],
    )?;

    let store = load_icao_truststore(base)?;
    assert_eq!(store.dsc_by_ski.by_ski.len(), 1);
    assert!(store.dsc_by_ski.by_ski.contains_key(&ski));

    Ok(())
}

#[test]
fn multi_entry_ski_array_with_different_fingerprint_is_rejected()
-> Result<(), PassportValidationError> {
    let temp_dir = copy_fixture_tree()?;
    let base = temp_dir.path();

    let key_pair = KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestKeypair,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let cert1 = generate_self_signed_certificate_for_keypair(&key_pair, 1)?;
    let cert2 = generate_self_signed_certificate_for_keypair(&key_pair, 2)?;
    let ski1 = extract_ski_from_certificate_der(cert1.as_slice())?;
    let ski2 = extract_ski_from_certificate_der(cert2.as_slice())?;
    assert_eq!(ski1, ski2);

    fs::write(
        base.join("current/dsc/by_ski/CONFLICT_1.pem"),
        cert1.as_slice(),
    )
    .map_err(|_| io_error())?;
    fs::write(
        base.join("current/dsc/by_ski/CONFLICT_2.pem"),
        cert2.as_slice(),
    )
    .map_err(|_| io_error())?;

    write_signer_index(
        base,
        &ski1,
        &["dsc/by_ski/CONFLICT_1.pem", "dsc/by_ski/CONFLICT_2.pem"],
    )?;

    let loaded = load_icao_truststore(base);
    assert!(matches!(
        loaded,
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::StructuralViolation,
        })
    ));

    Ok(())
}

#[test]
fn rejects_missing_required_index_file() -> Result<(), PassportValidationError> {
    let temp_dir = copy_fixture_tree()?;
    let base = temp_dir.path();
    fs::remove_file(base.join("current/index/truststore-v1.pb")).map_err(|_| io_error())?;

    let loaded = load_icao_truststore(base);
    assert!(matches!(
        loaded,
        Err(PassportValidationError::TruststoreIndexMissing {
            index: TruststoreIndexKind::ProtobufV1,
        })
    ));
    Ok(())
}

#[test]
fn rejects_index_path_outside_expected_prefix() -> Result<(), PassportValidationError> {
    let temp_dir = copy_fixture_tree()?;
    let base = temp_dir.path();
    write_signer_index(
        base,
        &ski_from_upper_hex(b"F65922C1E8ED3D7F5CD286EC3D5401765D7A8FF8")?,
        &["crl/by_issuer/5FBEC4B5729F4B3BBA75B099A14A0CD6B4F173AAE03596A957D84187A8EAD509.pem"],
    )?;

    let loaded = load_icao_truststore(base);
    assert!(matches!(
        loaded,
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::DscBySki,
            reason: ErrorReason::StructuralViolation,
        })
    ));
    Ok(())
}

#[test]
fn parsed_truststore_state_hash_is_repeatable_for_equal_input()
-> Result<(), PassportValidationError> {
    let temp_dir = copy_fixture_tree()?;
    let store_a = load_icao_truststore(temp_dir.path())?;
    let store_b = load_icao_truststore(temp_dir.path())?;

    let hash_a = truststore_state_digest(&store_a)?;
    let hash_b = truststore_state_digest(&store_b)?;
    assert_eq!(hash_a, hash_b);
    Ok(())
}

#[test]
fn parsed_truststore_state_hash_changes_when_fixture_changes() -> Result<(), PassportValidationError>
{
    let temp_dir = copy_fixture_tree()?;
    let base = temp_dir.path();
    let original = load_icao_truststore(base)?;
    let original_hash = truststore_state_digest(&original)?;

    let replacement_cert = generate_self_signed_certificate_with_keypair(999)?;
    fs::write(
        base.join("current/dsc/by_ski/REPLACEMENT.pem"),
        replacement_cert.as_slice(),
    )
    .map_err(|_| io_error())?;
    let replacement_ski = extract_ski_from_certificate_der(replacement_cert.as_slice())?;
    write_signer_index(base, &replacement_ski, &["dsc/by_ski/REPLACEMENT.pem"])?;

    let changed = load_icao_truststore(base)?;
    let changed_hash = truststore_state_digest(&changed)?;
    assert_ne!(original_hash, changed_hash);
    Ok(())
}

fn copy_fixture_tree() -> Result<TempDir, PassportValidationError> {
    let temp_dir = TempDir::new().map_err(|_| io_error())?;
    copy_dir_recursive(Path::new(SAMPLE_FIXTURE_ROOT), temp_dir.path())?;
    Ok(temp_dir)
}

fn copy_dir_recursive(source: &Path, destination: &Path) -> Result<(), PassportValidationError> {
    fs::create_dir_all(destination).map_err(|_| io_error())?;
    let entries = fs::read_dir(source).map_err(|_| io_error())?;
    for entry in entries {
        let entry = entry.map_err(|_| io_error())?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = entry.metadata().map_err(|_| io_error())?;
        if metadata.is_dir() {
            copy_dir_recursive(source_path.as_path(), destination_path.as_path())?;
        } else if metadata.is_file() {
            fs::copy(source_path.as_path(), destination_path.as_path()).map_err(|_| io_error())?;
        }
    }
    Ok(())
}

fn ski_from_upper_hex(hex: &[u8]) -> Result<SkiBytes, PassportValidationError> {
    if hex.len() != 40 {
        return Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSkiHexLen,
            reason: ErrorReason::InvalidLength,
        });
    }
    let mut output = [0_u8; 20];
    for (position, chunk) in hex.as_chunks::<2>().0.iter().enumerate() {
        let high = decode_hex(chunk[0])?;
        let low = decode_hex(chunk[1])?;
        output[position] = (high << 4) | low;
    }
    SkiBytes::from_slice(output.as_slice()).map_err(|reason| {
        PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSkiParse,
            reason,
        }
    })
}

fn decode_hex(input: u8) -> Result<u8, PassportValidationError> {
    match input {
        b'0'..=b'9' => Ok(input - b'0'),
        b'A'..=b'F' => Ok((input - b'A') + 10),
        _ => Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestHex,
            reason: ErrorReason::InvalidInput,
        }),
    }
}

fn generate_self_signed_certificate_with_keypair(
    serial: u64,
) -> Result<Vec<u8>, PassportValidationError> {
    let key_pair = KeyPair::generate().map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestKeypair,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    generate_self_signed_certificate_for_keypair(&key_pair, serial)
}

fn generate_self_signed_certificate_for_keypair(
    key_pair: &KeyPair,
    serial: u64,
) -> Result<Vec<u8>, PassportValidationError> {
    let mut params =
        CertificateParams::new(vec!["truststore-loader.test".to_string()]).map_err(|_| {
            PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::TestCertificateParams,
                reason: ErrorReason::InvalidInput,
            }
        })?;
    params.serial_number = Some(SerialNumber::from(serial));
    let cert = params
        .self_signed(key_pair)
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSelfSigned,
            reason: ErrorReason::ExternalDependencyFailure,
        })?;
    Ok(cert.der().as_ref().to_vec())
}

fn io_error() -> PassportValidationError {
    PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestIo,
        reason: ErrorReason::ExternalDependencyFailure,
    }
}

fn write_signer_index(
    root: &Path,
    ski: &SkiBytes,
    paths: &[&str],
) -> Result<(), PassportValidationError> {
    let mut index = protobuf_index()?;
    index.document_signers = vec![DocumentSignerIndex {
        subject_key_identifier_hex: ski.to_string().into(),
        paths: paths
            .iter()
            .map(|path| ArtifactPath {
                relative_path: (*path).into(),
            })
            .collect::<Vec<_>>()
            .into(),
    }]
    .into();
    write_protobuf_index(root, &index)
}

fn truststore_state_digest(
    store: &rmrtd_core::IcaoTruststore,
) -> Result<[u8; 32], PassportValidationError> {
    let mut hasher = Sha256::new();

    let mut csca_fingerprints: Vec<&str> = store
        .csca_trust_store
        .certificates
        .iter()
        .map(|cert| cert.fingerprint_sha1.as_str())
        .collect();
    csca_fingerprints.sort_unstable();
    for value in csca_fingerprints {
        hash_len_prefixed_bytes(&mut hasher, value.as_bytes())?;
    }

    for (ski, dsc) in &store.dsc_by_ski.by_ski {
        hash_len_prefixed_bytes(&mut hasher, ski.as_slice())?;
        hash_len_prefixed_bytes(&mut hasher, dsc.fingerprint.as_array().as_slice())?;
        hash_len_prefixed_bytes(&mut hasher, dsc.issuer_hash.as_array().as_slice())?;
        hash_len_prefixed_bytes(&mut hasher, dsc.serial.as_slice())?;
        hash_len_prefixed_bytes(&mut hasher, dsc.der.as_slice())?;
    }

    for (issuer, crl) in &store.crl_by_issuer.by_issuer {
        hash_len_prefixed_bytes(&mut hasher, issuer.as_array().as_slice())?;
        hash_len_prefixed_bytes(&mut hasher, crl.fingerprint.as_array().as_slice())?;
        hasher.update(crl.this_update.as_i64().to_be_bytes());
        match crl.next_update {
            Some(next) => {
                hasher.update([1_u8]);
                hasher.update(next.as_i64().to_be_bytes());
            }
            None => hasher.update([0_u8]),
        }
        hash_len_prefixed_bytes(&mut hasher, crl.der.as_slice())?;
    }

    for (issuer, serials) in &store.revoked_by_issuer.by_issuer {
        hash_len_prefixed_bytes(&mut hasher, issuer.as_array().as_slice())?;
        for serial in serials {
            hash_len_prefixed_bytes(&mut hasher, serial.as_slice())?;
        }
    }

    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

fn hash_len_prefixed_bytes(
    hasher: &mut Sha256,
    value: &[u8],
) -> Result<(), PassportValidationError> {
    let len = u64::try_from(value.len()).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestDigestLen,
        reason: ErrorReason::InvalidLength,
    })?;
    hasher.update(len.to_be_bytes());
    hasher.update(value);
    Ok(())
}
