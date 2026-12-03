// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The strict truststore reader requires the versioned protobuf index.
#![cfg(feature = "host-crypto")]
use rmrtd_core::errors::{ErrorReason, PassportValidationError, TruststoreIndexKind};
use rmrtd_core::load_icao_truststore;
use rmrtd_proto::TruststoreIndex;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
enum TestErrorReason {
    #[error("synthetic publication setup failed")]
    Fixture,
    #[error("protobuf publication encoding failed")]
    Encoding,
}

fn publication(root: &Path) -> Result<(), TestErrorReason> {
    std::fs::create_dir_all(root.join("current/index")).map_err(|_| TestErrorReason::Fixture)?;
    std::fs::write(
        root.join("current/masterList.pem"),
        include_bytes!("../../core/tests/fixtures/synthetic_truststore/current/masterList.pem"),
    )
    .map_err(|_| TestErrorReason::Fixture)?;
    for name in [
        "dsc_by_ski.json",
        "crl_by_issuer.json",
        "crl_revoked_by_issuer.json",
    ] {
        std::fs::write(root.join("current/index").join(name), b"{}")
            .map_err(|_| TestErrorReason::Fixture)?;
    }
    Ok(())
}

#[test]
fn strict_loader_never_falls_back_to_json_application_indexes() -> Result<(), TestErrorReason> {
    let directory = tempfile::tempdir().map_err(|_| TestErrorReason::Fixture)?;
    publication(directory.path())?;
    assert!(matches!(
        load_icao_truststore(directory.path()),
        Err(PassportValidationError::TruststoreIndexMissing {
            index: TruststoreIndexKind::ProtobufV1
        })
    ));
    std::fs::write(
        directory.path().join("current/index/truststore-v1.pb"),
        [0x08, 0x80],
    )
    .map_err(|_| TestErrorReason::Fixture)?;
    assert!(matches!(
        load_icao_truststore(directory.path()),
        Err(PassportValidationError::TruststoreIndexParse {
            index: TruststoreIndexKind::ProtobufV1,
            reason: ErrorReason::ParseFailed,
        })
    ));
    Ok(())
}

#[test]
fn strict_loader_accepts_a_versioned_protobuf_publication() -> Result<(), TestErrorReason> {
    let directory = tempfile::tempdir().map_err(|_| TestErrorReason::Fixture)?;
    publication(directory.path())?;
    let index = TruststoreIndex {
        schema_version: 1,
        document_signers: Default::default(),
        revocation_lists: Default::default(),
        revoked_serials: Default::default(),
    };
    let encoded = codec_proto::encode_protobuf(&index).map_err(|_| TestErrorReason::Encoding)?;
    std::fs::write(
        directory.path().join("current/index/truststore-v1.pb"),
        encoded.as_slice(),
    )
    .map_err(|_| TestErrorReason::Fixture)?;
    assert!(load_icao_truststore(directory.path()).is_ok());
    Ok(())
}
