// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    self, FixedRandom, TestResult, authentication, case, command_value, frame, mapping, nonce,
    rejected, response,
};
use rmrtd_core::pace::{PaceErrorReason as Reason, PaceStage};
use rmrtd_crypto::CryptoErrorReason;

#[test]
fn selection_denials_and_unexpected_payloads_stop_before_nonce_generation() -> TestResult {
    let row = case("icao_g1")?;
    for status in [0x6300u16, 0x63c2, 0x6a80, 0x6a88, 0x6c00, 0x6982] {
        rejected(
            row.start()?.accept(&status.to_be_bytes()),
            PaceStage::Select,
            Reason::Denied(status),
        );
    }
    rejected(row.start()?.accept(&[]), PaceStage::Select, Reason::Length);
    rejected(
        row.start()?.accept(&[0x90]),
        PaceStage::Select,
        Reason::Length,
    );
    rejected(
        row.start()?.accept(&[1, 0x90, 0]),
        PaceStage::Select,
        Reason::Structure,
    );
    Ok(())
}

#[test]
fn nonce_shapes_tags_and_resource_bounds_are_exact() -> TestResult {
    for id in ["icao_g1", "icao_h1"] {
        let row = case(id)?;
        for length in [0, 1, 15, 17, 65, 80] {
            rejected(
                nonce(&row)?.accept(
                    &response(0x80, &vec![0; length])?,
                    &mut FixedRandom::new(&row)?,
                ),
                PaceStage::Nonce,
                Reason::Length,
            );
        }
        if id == "icao_h1" {
            rejected(
                nonce(&row)?.accept(&response(0x80, &[0; 32])?, &mut FixedRandom::new(&row)?),
                PaceStage::Nonce,
                Reason::Length,
            );
        }
        rejected(
            nonce(&row)?.accept(&response(0x81, &[0; 16])?, &mut FixedRandom::new(&row)?),
            PaceStage::Nonce,
            Reason::Structure,
        );
        rejected(
            nonce(&row)?.accept(&[0; 1027], &mut FixedRandom::new(&row)?),
            PaceStage::Nonce,
            Reason::Length,
        );
    }
    Ok(())
}

#[test]
fn mapping_rejects_reflection_invalid_points_and_nonempty_integrated_acknowledgments() -> TestResult
{
    let row = case("icao_g1")?;
    let local = command_value(&row.command(2)?)?;
    let (state, mut rng) = mapping(&row)?;
    rejected(
        state.accept(&response(0x82, &local)?, &mut rng),
        PaceStage::Mapping,
        Reason::Reflection,
    );
    assert_eq!(rng.calls, 1);
    for value in [vec![], vec![0; 65], vec![4; 65]] {
        let (state, mut rng) = mapping(&row)?;
        let expected = if value.is_empty() {
            CryptoErrorReason::PrimitiveInvalidLength
        } else {
            CryptoErrorReason::PrimitiveInvalidParameter
        };
        rejected(
            state.accept(&response(0x82, &value)?, &mut rng),
            PaceStage::Mapping,
            Reason::Group(expected),
        );
        assert_eq!(rng.calls, 1);
    }
    let row = case("icao_h1")?;
    let (state, mut rng) = mapping(&row)?;
    rejected(
        state.accept(&response(0x82, &[1])?, &mut rng),
        PaceStage::Mapping,
        Reason::Structure,
    );
    assert_eq!(rng.calls, 1);
    Ok(())
}

#[test]
fn agreement_rejects_reflection_noncanonical_dh_and_invalid_ec_peers() -> TestResult {
    for id in ["icao_g1", "icao_g2"] {
        let row = case(id)?;
        let local = command_value(&row.command(3)?)?;
        rejected(
            support::agreement(&row)?.accept(&response(0x84, &local)?),
            PaceStage::Agreement,
            Reason::Reflection,
        );
        let invalid = if id == "icao_g1" {
            vec![0; 65]
        } else {
            vec![0, 2]
        };
        let reason = if id == "icao_g1" {
            Reason::Group(CryptoErrorReason::PrimitiveInvalidParameter)
        } else {
            Reason::Structure
        };
        rejected(
            support::agreement(&row)?.accept(&response(0x84, &invalid)?),
            PaceStage::Agreement,
            reason,
        );
    }
    Ok(())
}

#[test]
fn every_authentication_token_bit_mutation_is_rejected() -> TestResult {
    let row = case("icao_g1")?;
    let original = row.response(4)?;
    for index in 4..12 {
        for shift in 0..8 {
            let mut changed = original.clone();
            changed[index] ^= 1 << shift;
            rejected(
                authentication(&row)?.finish(&changed),
                PaceStage::Authentication,
                Reason::Authentication,
            );
        }
    }
    Ok(())
}

#[test]
fn authenticated_data_objects_cannot_be_missing_duplicated_reordered_or_extended() -> TestResult {
    let row = case("icao_g1")?;
    let token = &row.response(4)?[4..12];
    let token_object = frame(0x86, token)?;
    for body in [
        vec![],
        frame(0x85, token)?,
        frame(0x86, &token[..7])?,
        [token_object.clone(), token_object.clone()].concat(),
        [token_object.clone(), frame(0x8a, &[0; 48])?].concat(),
        [frame(0x87, b"DETEST00001")?, token_object.clone()].concat(),
        [token_object.clone(), frame(0x88, b"DETEST00001")?].concat(),
        [token_object.clone(), frame(0x87, b"A")?, frame(0x87, b"B")?].concat(),
    ] {
        let mut raw = frame(0x7c, &body)?;
        raw.extend_from_slice(&[0x90, 0]);
        rejected(
            authentication(&row)?.finish(&raw),
            PaceStage::Authentication,
            Reason::Structure,
        );
    }
    Ok(())
}

#[test]
fn authority_references_remain_unverified_bounded_hints() -> TestResult {
    let row = case("icao_g1")?;
    let token = &row.response(4)?[4..12];
    let body = [
        frame(0x86, token)?,
        frame(0x87, b"DETEST00002")?,
        frame(0x88, b"DETEST00001")?,
    ]
    .concat();
    let raw = [frame(0x7c, &body)?, vec![0x90, 0]].concat();
    let session = authentication(&row)?.finish(&raw)?;
    assert_eq!(
        session.authority_references().current(),
        Some(b"DETEST00002".as_slice())
    );
    assert_eq!(
        session.authority_references().previous(),
        Some(b"DETEST00001".as_slice())
    );
    for hint in [vec![], vec![b'A'; 17], vec![0x00], vec![0x7f], vec![0x9f]] {
        let body = [frame(0x86, token)?, frame(0x87, &hint)?].concat();
        let raw = [frame(0x7c, &body)?, vec![0x90, 0]].concat();
        rejected(
            authentication(&row)?.finish(&raw),
            PaceStage::Authentication,
            Reason::Structure,
        );
    }
    Ok(())
}

#[test]
fn cam_requires_encrypted_data_and_rejects_decryption_failures_after_token_check() -> TestResult {
    let row = case("icao_i1")?;
    let original = row.response(4)?;
    let token = &original[4..12];
    rejected(
        authentication(&row)?.finish(&response(0x86, token)?),
        PaceStage::Authentication,
        Reason::Structure,
    );
    let body = [frame(0x86, token)?, frame(0x8a, &[0; 48])?].concat();
    let raw = [frame(0x7c, &body)?, vec![0x90, 0]].concat();
    rejected(
        authentication(&row)?.finish(&raw),
        PaceStage::Authentication,
        Reason::ChipEvidence,
    );
    let body = [frame(0x86, token)?, frame(0x8a, &[0; 32])?].concat();
    let raw = [frame(0x7c, &body)?, vec![0x90, 0]].concat();
    rejected(
        authentication(&row)?.finish(&raw),
        PaceStage::Authentication,
        Reason::Structure,
    );
    Ok(())
}

#[test]
fn entropy_failures_and_mapping_key_reuse_have_no_session_handoff() -> TestResult {
    let row = case("icao_g1")?;
    let mut rng = FixedRandom::new(&row)?;
    rng.fail_at = Some(1);
    rejected(
        nonce(&row)?.accept(&row.response(1)?, &mut rng),
        PaceStage::Mapping,
        Reason::Random,
    );
    assert_eq!(rng.calls, 1);
    let (state, mut rng) = mapping(&row)?;
    rng.fail_at = Some(2);
    rejected(
        state.accept(&row.response(2)?, &mut rng),
        PaceStage::Mapping,
        Reason::Random,
    );
    let mut repeated = case("icao_g1")?;
    repeated.entropy[1] = repeated.entropy[0].clone();
    let (state, mut rng) = mapping(&repeated)?;
    rejected(
        state.accept(&repeated.response(2)?, &mut rng),
        PaceStage::Mapping,
        Reason::Random,
    );
    Ok(())
}
