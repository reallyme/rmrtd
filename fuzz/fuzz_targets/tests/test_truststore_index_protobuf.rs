// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use rmrtd_core::load_icao_truststore;
use std::fs;
use tempfile::tempdir;

const MASTER_LIST_PEM: &[u8] = include_bytes!(
    "../../../crates/core/tests/fixtures/synthetic_truststore/current/masterList.pem"
);

fuzz_target!(|data: &[u8]| {
    let Ok(directory) = tempdir() else {
        return;
    };
    let root = directory.path();
    if fs::create_dir_all(root.join("current/index")).is_err()
        || fs::write(root.join("current/masterList.pem"), MASTER_LIST_PEM).is_err()
        || fs::write(root.join("current/index/truststore-v1.pb"), data).is_err()
    {
        return;
    }
    // Exercise the complete persisted boundary: protobuf decoding, version
    // checks, duplicate keys, path confinement and certificate/index binding.
    let _ = load_icao_truststore(root);
});
