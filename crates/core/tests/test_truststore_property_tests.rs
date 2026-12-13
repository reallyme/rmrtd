// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest::prelude::{ProptestConfig, any, prop_assume, proptest};
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::{
    PassportValidationError, crl_entry_from_der, dsc_entry_from_der, load_icao_truststore,
    revoked_serials_from_crl_der,
};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const CERT_FIXTURE_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/test_cert.pem");

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        max_local_rejects: 65_536,
        .. ProptestConfig::default()
    })]

    #[test]
    fn dsc_der_parser_is_non_panicking_on_arbitrary_bytes(input in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = dsc_entry_from_der(input.as_slice());
    }

    #[test]
    fn crl_der_parser_is_non_panicking_on_arbitrary_bytes(input in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = crl_entry_from_der(input.as_slice());
        let _ = revoked_serials_from_crl_der(input.as_slice());
    }

    #[test]
    fn truststore_index_ingestion_is_non_panicking_on_arbitrary_protobuf_bytes(
        index_bytes in proptest::collection::vec(any::<u8>(), 0..4096)
    ) {
        let temp_dir = setup_minimal_temp_truststore(index_bytes.as_slice());
        prop_assume!(temp_dir.is_ok());
        let temp_dir = match temp_dir {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let _ = load_icao_truststore(temp_dir.path());
    }
}

fn setup_minimal_temp_truststore(
    dsc_index_bytes: &[u8],
) -> Result<TempDir, PassportValidationError> {
    let temp_dir = TempDir::new().map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestTempdir,
        reason: ErrorReason::ExternalDependencyFailure,
    })?;
    let root = temp_dir.path();
    fs::create_dir_all(root.join("current/index")).map_err(|_| io_error())?;

    let master_list = fs::read(Path::new(CERT_FIXTURE_PATH)).map_err(|_| io_error())?;
    fs::write(root.join("current/masterList.pem"), master_list.as_slice())
        .map_err(|_| io_error())?;
    fs::write(root.join("current/index/truststore-v1.pb"), dsc_index_bytes)
        .map_err(|_| io_error())?;

    Ok(temp_dir)
}

fn io_error() -> PassportValidationError {
    PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestIo,
        reason: ErrorReason::ExternalDependencyFailure,
    }
}
