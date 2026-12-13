// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CaErrorReason as R, Random, TestErrorReason, Transport, bytes, case, mode, old, parse,
    wire_mode, wires,
};
use rmrtd_core::chip_authentication::{CaStage, CaTransportErrorReason};
#[test]
fn independent_protected_kat_at_and_chaining_restart_then_confirm() -> Result<(), TestErrorReason> {
    for wire in wires()? {
        let row = case(&wire.case_id)?;
        let key = parse(&row, mode(&wire))?;
        let agreement = key.start(&mut Random::new(bytes(&row.terminal_scalar)?))?;
        let mut transport = Transport::new(&wire, true)?;
        let session = agreement.establish(&mut transport, old(&wire)?, wire_mode(&wire))?;
        assert_eq!(session.suite(), key.suite());
        assert_eq!(session.compressed_public_key(), bytes(&row.compressed)?);
        let confirmed = session.confirm(&mut transport)?;
        assert_eq!(confirmed.compressed_public_key(), bytes(&row.compressed)?);
        assert_eq!(confirmed.suite(), key.suite());
        let channel = confirmed.into_channel();
        let mut counter = vec![0; if row.suite == 0 { 8 } else { 16 }];
        *counter.last_mut().ok_or(TestErrorReason::Fixture)? = 2;
        assert_eq!(channel.expose_counter()?, counter);
        assert_eq!(transport.calls, wire.commands.len() + 1);
        assert!(!transport.wrong);
    }
    Ok(())
}
#[test]
fn transport_failure_and_impossible_response_lengths_never_retry() -> Result<(), TestErrorReason> {
    let wire = wires()?
        .into_iter()
        .find(|r| r.case_id == "d1_s1_pkcs3_ordinary" && r.wire == "chained")
        .ok_or(TestErrorReason::Fixture)?;
    let row = case(&wire.case_id)?;
    let key = parse(&row, mode(&wire))?;
    for fail_at in 0..wire.commands.len() {
        let mut transport = Transport::new(&wire, true)?;
        transport.fail_at = Some(fail_at);
        let err = key
            .start(&mut Random::new(bytes(&row.terminal_scalar)?))?
            .establish(&mut transport, old(&wire)?, wire_mode(&wire))
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(
            err.reason(),
            R::Transport(CaTransportErrorReason::Disconnected)
        );
        assert_eq!(transport.calls, fail_at + 1);
        assert!(!transport.wrong);
    }
    for size in [0, 1, 513, usize::MAX] {
        let mut transport = Transport::new(&wire, true)?;
        transport.size = Some(size);
        assert_eq!(
            key.start(&mut Random::new(bytes(&row.terminal_scalar)?))?
                .establish(&mut transport, old(&wire)?, wire_mode(&wire))
                .err()
                .map(|e| e.reason()),
            Some(R::Length)
        );
        assert_eq!(transport.calls, 1);
    }
    Ok(())
}
#[test]
fn every_old_response_and_fresh_confirmation_authenticates_before_progress()
-> Result<(), TestErrorReason> {
    for wire in wires()? {
        let row = case(&wire.case_id)?;
        let key = parse(&row, mode(&wire))?;
        for index in 0..wire.commands.len() {
            let mut transport = Transport::new(&wire, true)?;
            let response = transport
                .responses
                .get_mut(index)
                .ok_or(TestErrorReason::Fixture)?;
            *response.first_mut().ok_or(TestErrorReason::Fixture)? ^= 1;
            assert!(
                key.start(&mut Random::new(bytes(&row.terminal_scalar)?))?
                    .establish(&mut transport, old(&wire)?, wire_mode(&wire))
                    .is_err()
            );
            assert_eq!(transport.calls, index + 1);
        }
        let mut transport = Transport::new(&wire, true)?;
        let session = key
            .start(&mut Random::new(bytes(&row.terminal_scalar)?))?
            .establish(&mut transport, old(&wire)?, wire_mode(&wire))?;
        *transport
            .responses
            .last_mut()
            .and_then(|r| r.first_mut())
            .ok_or(TestErrorReason::Fixture)? ^= 1;
        let error = session
            .confirm(&mut transport)
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(error.stage(), CaStage::Confirmation);
        assert_eq!(transport.calls, wire.commands.len() + 1);
    }
    Ok(())
}
#[test]
fn authenticated_status_structure_and_old_key_responses_cannot_confirm_ca()
-> Result<(), TestErrorReason> {
    for wire in wires()? {
        let row = case(&wire.case_id)?;
        let key = parse(&row, mode(&wire))?;
        for index in 0..wire.commands.len() {
            for (responses, reason) in [
                (&wire.denied_responses, R::Denied(0x6982)),
                (&wire.invalid_structure_responses, R::Structure),
            ] {
                let mut transport = Transport::new(&wire, true)?;
                transport.responses[index] = bytes(&responses[index])?;
                let result = key
                    .start(&mut Random::new(bytes(&row.terminal_scalar)?))?
                    .establish(&mut transport, old(&wire)?, wire_mode(&wire));
                let reason =
                    if reason == R::Structure && wire.commands[index].get(2..4) == Some("22") {
                        R::SecureMessaging(
                            rmrtd_core::SecureMessagingErrorReason::ResponseAuthentication,
                        )
                    } else {
                        reason
                    };
                assert_eq!(result.err().map(|e| e.reason()), Some(reason));
                assert_eq!(transport.calls, index + 1);
                assert!(!transport.wrong);
            }
        }
        for (response, reason) in [
            (&wire.old_key_confirmation, None),
            (&wire.wrong_confirmation, Some(R::Confirmation)),
            (&wire.short_confirmation, Some(R::Confirmation)),
            (&wire.confirmation_denied, Some(R::Denied(0x6982))),
        ] {
            let mut transport = Transport::new(&wire, true)?;
            *transport
                .responses
                .last_mut()
                .ok_or(TestErrorReason::Fixture)? = bytes(response)?;
            let session = key
                .start(&mut Random::new(bytes(&row.terminal_scalar)?))?
                .establish(&mut transport, old(&wire)?, wire_mode(&wire))?;
            let error = session
                .confirm(&mut transport)
                .err()
                .ok_or(TestErrorReason::Fixture)?;
            assert_eq!(error.stage(), CaStage::Confirmation);
            if let Some(reason) = reason {
                assert_eq!(error.reason(), reason)
            }
            assert_eq!(transport.calls, wire.commands.len() + 1);
        }
    }
    Ok(())
}
