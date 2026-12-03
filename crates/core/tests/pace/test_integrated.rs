// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    self, FixedRandom, TestErrorReason, TestResult, bytes, command_value, finish, frame, mapping,
    nonce, rejected, response,
};
use rmrtd_core::pace::{PaceErrorReason as R, PacePolicy, PaceStage, PaceSuite};
use rmrtd_core::security::infos::{Mapping, StandardDomain};
use serde::Deserialize;
use std::collections::BTreeSet;

const DOMAINS: [u8; 13] = [0, 1, 2, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18];

fn cases() -> Result<Vec<support::Case>, TestErrorReason> {
    Ok(support::matrix()?
        .cases
        .into_iter()
        .filter(|row| row.id.contains("_im_"))
        .collect())
}

#[test]
fn every_permitted_standard_domain_and_cipher_has_an_independent_transcript() -> TestResult {
    let rows = cases()?;
    let mut covered = BTreeSet::new();
    for row in &rows {
        let suite = row.suite()?;
        assert_eq!(suite.mapping(), Mapping::Integrated);
        let oid = bytes(&row.oid)?;
        let cipher = *oid.last().ok_or(TestErrorReason::Fixture)?;
        assert!(covered.insert((suite.domain().id(), cipher)));
        let chip = row.response(1)?;
        assert_eq!(chip.len(), if cipher <= 2 { 22 } else { 38 });
        assert_eq!(
            bytes(&row.entropy[0])?.len(),
            [16, 16, 24, 32][usize::from(cipher - 1)]
        );
        assert_eq!(row.response(2)?, [0x7c, 2, 0x82, 0, 0x90, 0]);
    }
    let expected = DOMAINS
        .into_iter()
        .flat_map(|id| (1..=4).map(move |cipher| (id, cipher)))
        .collect();
    assert_eq!(covered, expected);
    assert_eq!(rows.len(), 52);
    Ok(())
}

#[test]
fn reduced_strength_opt_in_and_forbidden_domain_are_checked_before_any_exchange() -> TestResult {
    for domain in StandardDomain::ALL {
        for cipher in 1..=4 {
            let branch = if domain.id() < 3 { 3 } else { 4 };
            let oid = [4, 0, 127, 0, 7, 2, 2, 4, branch, cipher];
            let permissive = PaceSuite::new(&oid, domain, PacePolicy::AllowReducedStrength);
            let modern = PaceSuite::new(&oid, domain, PacePolicy::ModernOnly);
            if domain.id() == 10 {
                assert_eq!(permissive, Err(R::Domain));
                assert_eq!(modern, Err(R::Domain));
            } else {
                assert_eq!(permissive?.domain(), domain);
                if cipher == 1 || matches!(domain.id(), 0 | 8 | 9 | 11) {
                    assert_eq!(modern, Err(R::Policy));
                } else {
                    assert_eq!(modern?.domain(), domain);
                }
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Boundaries {
    schema_version: u8,
    data_class: String,
    source_section: String,
    cases: Vec<support::Case>,
}

#[test]
fn zero_and_leading_zero_nonces_keep_their_full_width_in_all_52_profiles() -> TestResult {
    let source: Boundaries = serde_json::from_str(include_str!(
        "../../../../vectors/pace/integrated_boundaries.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(source.schema_version, 1);
    assert_eq!(source.data_class, "public_synthetic_protocol_vectors");
    assert_eq!(
        source.source_section,
        "ICAO Doc 9303-11 4.4.3.3.2; Appendix B.2"
    );
    assert_eq!(source.cases.len(), 104);
    let mut ids = BTreeSet::new();
    for row in source.cases {
        assert!(ids.insert(row.id.clone()));
        if row.id.ends_with("zero_terminal_nonce") {
            assert!(bytes(&row.entropy[0])?.iter().all(|byte| *byte == 0));
        }
        let session = finish(&row)?;
        assert_eq!(
            session.encryption_key(),
            bytes(&row.encryption_key)?,
            "{}",
            row.id
        );
        assert_eq!(
            session.authentication_key(),
            bytes(&row.authentication_key)?,
            "{}",
            row.id
        );
    }
    Ok(())
}

#[test]
fn every_suite_enforces_exact_chip_and_terminal_nonce_widths() -> TestResult {
    use rmrtd_core::pace::{PaceCommand, PaceKeyReference, PaceParameterReference};
    for row in cases()? {
        let suite = row.suite()?;
        let chip_len = row
            .response(1)?
            .len()
            .checked_sub(6)
            .ok_or(TestErrorReason::Fixture)?;
        let terminal_len = bytes(&row.entropy[0])?.len();
        for length in [0, 1, 8, 15, 16, 17, 24, 31, 32, 33, 48, 64, 80] {
            if length != chip_len {
                let mut rng = FixedRandom::new(&row)?;
                rejected(
                    nonce(&row)?.accept(&response(0x80, &vec![0; length])?, &mut rng),
                    PaceStage::Nonce,
                    R::Length,
                );
                assert_eq!(rng.calls, 0);
            }
            if length != terminal_len {
                assert_eq!(
                    PaceCommand::general_authenticate(suite, PaceStage::Mapping, &vec![0; length])
                        .err(),
                    Some(R::Length)
                );
            }
        }
        let command = PaceCommand::select(
            suite,
            PaceKeyReference::Can,
            PaceParameterReference::Include,
        )?;
        assert!(command.encoded().ends_with(&[0x84, 1, suite.domain().id()]));
    }
    Ok(())
}

#[test]
fn malformed_mapping_acknowledgments_never_draw_an_agreement_scalar() -> TestResult {
    let empty = frame(0x82, &[])?;
    let duplicate = [empty.clone(), empty].concat();
    let extra = [frame(0x82, &[])?, frame(0x83, &[])?].concat();
    let responses = [
        response(0x82, &[0])?,
        response(0x81, &[])?,
        [frame(0x7c, &[])?, vec![0x90, 0]].concat(),
        [frame(0x7c, &duplicate)?, vec![0x90, 0]].concat(),
        [frame(0x7c, &extra)?, vec![0x90, 0]].concat(),
    ];
    for row in cases()? {
        for raw in &responses {
            let (state, mut rng) = mapping(&row)?;
            rejected(
                state.accept(raw, &mut rng),
                PaceStage::Mapping,
                R::Structure,
            );
            assert_eq!(rng.calls, 1);
        }
    }
    Ok(())
}

#[test]
fn reflected_agreement_keys_and_bad_tokens_cannot_yield_an_im_session() -> TestResult {
    for row in cases()? {
        let local = command_value(&row.command(3)?)?;
        rejected(
            support::agreement(&row)?.accept(&response(0x84, &local)?),
            PaceStage::Agreement,
            R::Reflection,
        );
        let mut token = command_value(&row.command(4)?)?;
        // A peer must confirm the terminal key, rather than echo its token.
        rejected(
            support::authentication(&row)?.finish(&response(0x86, &token)?),
            PaceStage::Authentication,
            R::Authentication,
        );
        let valid = row.response(4)?;
        token.copy_from_slice(valid.get(4..12).ok_or(TestErrorReason::Fixture)?);
        token[0] ^= 1;
        rejected(
            support::authentication(&row)?.finish(&response(0x86, &token)?),
            PaceStage::Authentication,
            R::Authentication,
        );
    }
    Ok(())
}

#[test]
fn identity_off_curve_and_wrong_width_peers_fail_at_the_im_agreement_boundary() -> TestResult {
    use rmrtd_crypto::CryptoErrorReason;
    for row in cases()? {
        let local = command_value(&row.command(3)?)?;
        let (invalid, reason) = if row.domain < 3 {
            (
                vec![1],
                R::Group(CryptoErrorReason::PrimitiveInvalidParameter),
            )
        } else {
            let mut point = vec![0; local.len()];
            point[0] = 4;
            (
                point,
                R::Group(CryptoErrorReason::PrimitiveInvalidParameter),
            )
        };
        rejected(
            support::agreement(&row)?.accept(&response(0x84, &invalid)?),
            PaceStage::Agreement,
            reason,
        );
        let reason = if row.domain < 3 {
            R::Structure
        } else {
            R::Group(CryptoErrorReason::PrimitiveInvalidLength)
        };
        rejected(
            support::agreement(&row)?.accept(&response(0x84, &[])?),
            PaceStage::Agreement,
            reason,
        );
    }
    Ok(())
}

#[test]
fn entropy_failure_at_either_im_draw_consumes_the_exchange() -> TestResult {
    for row in cases()? {
        let mut rng = FixedRandom::new(&row)?;
        rng.fail_at = Some(1);
        rejected(
            nonce(&row)?.accept(&row.response(1)?, &mut rng),
            PaceStage::Mapping,
            R::Random,
        );
        assert_eq!(rng.calls, 1);
        let (state, mut rng) = mapping(&row)?;
        rng.fail_at = Some(2);
        rejected(
            state.accept(&row.response(2)?, &mut rng),
            PaceStage::Mapping,
            R::Random,
        );
        assert_eq!(rng.calls, 2);
    }
    Ok(())
}
