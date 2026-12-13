// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{Clock, Signer, TestErrorReason, Transport, raw_chain, request, wire_support};
use rmrtd_core::terminal_authentication::{CvcDate, TaErrorReason as R, TaStage};

#[test]
fn server_verified_ca_retains_issuer_session_profile_and_freshness_context()
-> Result<(), TestErrorReason> {
    let corpus = wire_support::corpus()?;
    let wire = corpus
        .cases
        .iter()
        .find(|w| w.id == "ec_d12_s3_ca13_s1_extended_bac_fillers")
        .ok_or(TestErrorReason::Fixture)?;
    let raw = raw_chain(wire)?;
    let identity = corpus.identifiers.first().ok_or(TestErrorReason::Fixture)?;
    let verified = wire_support::verified_ca()?;
    let document = verified.document_binding().to_vec();
    let session = verified.session_binding().to_vec();
    let fingerprint = verified.challenge_fingerprint().to_vec();
    let suite = verified.suite();
    let key_id = verified.key_id();
    let at = verified.verified_at();
    let mut clock = Clock {
        values: vec![CvcDate::from_ymd(2026, 7, 3)?; 3],
        calls: 0,
        fail_at: None,
    };
    let mut transport = Transport::new(&wire.commands, &wire.responses)?;
    let result = request(wire, &raw, identity)?.authenticate_verified(
        verified,
        &mut transport,
        &mut Signer::new(wire)?,
        &mut clock,
    )?;
    let binding = result.issuer_binding().ok_or(TestErrorReason::Fixture)?;
    assert_eq!(binding.document_binding(), document);
    assert_eq!(binding.session_binding(), session);
    assert_eq!(binding.challenge_fingerprint(), fingerprint);
    assert_eq!(binding.ca_suite(), suite);
    assert_eq!(binding.ca_key_id(), key_id);
    assert_eq!(binding.ca_verified_at(), at);
    assert_eq!(transport.calls, wire.commands.len());
    assert!(!transport.wrong_command);
    Ok(())
}
#[test]
fn a_failed_server_bound_attempt_cannot_return_an_authorized_result() -> Result<(), TestErrorReason>
{
    let corpus = wire_support::corpus()?;
    let wire = corpus
        .cases
        .iter()
        .find(|w| w.id == "ec_d12_s3_ca13_s1_extended_bac_fillers")
        .ok_or(TestErrorReason::Fixture)?;
    let raw = raw_chain(wire)?;
    let identity = corpus.identifiers.first().ok_or(TestErrorReason::Fixture)?;
    let mut transport = Transport::new(&wire.commands, &wire.responses)?;
    let mut clock = Clock::fixed()?;
    clock.fail_at = Some(0);
    let error = request(wire, &raw, identity)?
        .authenticate_verified(
            wire_support::verified_ca()?,
            &mut transport,
            &mut Signer::new(wire)?,
            &mut clock,
        )
        .err()
        .ok_or(TestErrorReason::Fixture)?;
    assert_eq!(error.stage, TaStage::Prepare);
    assert!(matches!(error.reason, R::Clock(_)));
    assert_eq!(transport.calls, 0);
    Ok(())
}
