// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MrzCountryCode;
fn is_valid_mrz_country_code(code: &str) -> bool {
    MrzCountryCode::parse(code).is_ok()
}

#[test]
fn accepts_iso_alpha3_codes() {
    assert!(is_valid_mrz_country_code("USA"));
    assert!(is_valid_mrz_country_code("NLD"));
    assert!(is_valid_mrz_country_code("DEU"));
}

#[test]
fn accepts_icao_extension_codes() {
    assert!(is_valid_mrz_country_code("UTO"));
    assert!(is_valid_mrz_country_code("RKS"));
    assert!(is_valid_mrz_country_code("XXA"));
    assert!(is_valid_mrz_country_code("D<<"));
}

#[test]
fn rejects_non_registry_codes() {
    assert!(!is_valid_mrz_country_code("ZZZ"));
    assert!(!is_valid_mrz_country_code("AA"));
    assert!(!is_valid_mrz_country_code("A1A"));
    assert!(!is_valid_mrz_country_code("abc"));
}
