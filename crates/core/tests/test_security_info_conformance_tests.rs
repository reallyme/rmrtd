// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Every caller supplies a bounded static fixture and a single-octet identifier.
// A construction failure must fail the test rather than substitute a malformed value.
#[allow(clippy::expect_used)]
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let identifier = <&[u8; 1]>::try_from(tag).expect("static single-octet test identifier");
    rmrtd_core::dg::encoding::encode_lds_envelope(u32::from(identifier[0]), value)
        .expect("bounded static test encoding")
        .to_vec()
}
#[allow(clippy::expect_used)]
fn oid_tlv(oid: &str) -> Vec<u8> {
    rmrtd_core::encode_oid_der(oid).expect("fixed valid test OID")
}

fn integer_tlv(value: u8) -> Vec<u8> {
    tlv(&[0x02], &[value])
}

#[path = "security_info_conformance_tests/test_algorithms.rs"]
mod algorithms;
#[path = "security_info_conformance_tests/test_cases_1.rs"]
mod cases_1;
#[path = "security_info_conformance_tests/test_cases_2.rs"]
mod cases_2;
#[path = "security_info_conformance_tests/test_cases_3.rs"]
mod cases_3;

fn standard_domain_algorithm(id: u64) -> Result<Vec<u8>, rmrtd_core::SecurityInfoError> {
    let error = || {
        rmrtd_core::SecurityInfoError::Validation(
            rmrtd_core::errors::SecurityInfoErrorReason::Structure,
        )
    };
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../vectors/positive/security_standard_domains.json"
    ))
    .map_err(|_| error())?;
    let domain = fixtures["domains"]
        .as_array()
        .ok_or_else(error)?
        .iter()
        .find(|d| d["id"].as_u64() == Some(id))
        .ok_or_else(error)?;
    hex::decode(domain["algorithm_hex"].as_str().ok_or_else(error)?).map_err(|_| error())
}
