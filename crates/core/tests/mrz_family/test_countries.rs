// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{LAYOUTS, Wire};
use rmrtd_core::dg::country_codes::{MrzCountryCode, MrzCountryKind, supported_mrz_codes};
use rmrtd_core::dg::mrz_info::parse_mrz;
use rmrtd_core::errors::{DataGroupValidationError, MrzErrorReason};
use std::collections::BTreeSet;
#[test]
fn registry_is_unique_and_exhaustive_over_three_letter_domain() -> Result<(), MrzErrorReason> {
    let codes: BTreeSet<_> = supported_mrz_codes().collect();
    assert_eq!(codes.len(), 278);
    for a in b'A'..=b'Z' {
        for b in b'A'..=b'Z' {
            for c in b'A'..=b'Z' {
                let bytes = [a, b, c];
                let text =
                    std::str::from_utf8(&bytes).map_err(|_| MrzErrorReason::UnknownCountry)?;
                assert_eq!(MrzCountryCode::parse(text).is_ok(), codes.contains(text));
            }
        }
    }
    for code in codes {
        assert_eq!(MrzCountryCode::parse(code)?.as_str(), code);
    }
    Ok(())
}
#[test]
fn country_classifications_do_not_conflate_wire_codes() -> Result<(), MrzErrorReason> {
    for (code, kind) in [
        ("DEU", MrzCountryKind::Iso),
        ("D<<", MrzCountryKind::ExceptionalState),
        ("RKS", MrzCountryKind::ExceptionalState),
        ("GBD", MrzCountryKind::BritishStatus),
        ("UNO", MrzCountryKind::Organization),
        ("XCE", MrzCountryKind::Organization),
        ("XES", MrzCountryKind::Organization),
        ("XMP", MrzCountryKind::Organization),
        ("XDC", MrzCountryKind::Organization),
        ("XXA", MrzCountryKind::NationalityStatus),
        ("XXX", MrzCountryKind::NationalityStatus),
        ("EUE", MrzCountryKind::Reserved),
        ("UTO", MrzCountryKind::Specimen),
        ("ANT", MrzCountryKind::Deprecated),
        ("NTZ", MrzCountryKind::Deprecated),
    ] {
        let parsed = MrzCountryCode::parse(code)?;
        assert_eq!(parsed.kind(), kind);
        assert!(!format!("{parsed:?}").contains(code));
    }
    for invalid in [
        "ZZZ", "ROM", "SUN", "abc", "AA", "AAAA", "A1A", "<<<", "IAO",
    ] {
        assert_eq!(
            MrzCountryCode::parse(invalid).err(),
            Some(MrzErrorReason::UnknownCountry)
        );
    }
    Ok(())
}
#[test]
fn every_registered_issuer_and_nationality_is_recognized_in_each_layout()
-> Result<(), DataGroupValidationError> {
    for layout in LAYOUTS {
        for code in supported_mrz_codes() {
            let mut wire = Wire::new(layout);
            wire.bytes[2..5].copy_from_slice(code.as_bytes());
            wire.bytes[wire.nationality.clone()].copy_from_slice(code.as_bytes());
            wire.refresh();
            parse_mrz(&wire.bytes)?;
        }
    }
    Ok(())
}

#[test]
fn iso_baseline_matches_independent_public_registry_fixture() -> Result<(), MrzErrorReason> {
    let expected: BTreeSet<_> = include_str!("../../../../vectors/positive/mrz_iso_alpha3.txt")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect();
    assert_eq!(expected.len(), 249);
    let actual: BTreeSet<_> = supported_mrz_codes()
        .filter(|code| {
            MrzCountryCode::parse(code).is_ok_and(|value| value.kind() == MrzCountryKind::Iso)
        })
        .collect();
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn erased_country_does_not_become_a_registered_identity() -> Result<(), MrzErrorReason> {
    use zeroize::Zeroize;
    let mut code = MrzCountryCode::parse("USA")?;
    code.zeroize();
    assert_eq!(code.as_str(), "");
    assert_eq!(code.kind(), MrzCountryKind::Erased);
    Ok(())
}
