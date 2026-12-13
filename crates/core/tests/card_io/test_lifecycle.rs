// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{Control, Script, TestError, TestResult, corpus, pace_connection};
use rmrtd_core::{
    bac::{BacPolicy, BacRetryPolicy, establish_bac},
    card_io::{
        CardCapabilities, CardChannel, CardChannelKind, CardConnection, CardConnectionState,
        CardErrorReason as R, CardProtocol, CardStage, CardTransportErrorReason,
    },
};
#[test]
fn real_bac_exchange_has_one_linear_handoff_and_no_caller_success_import() -> TestResult {
    let commands = vec![
        "00a4040c07a0000002471001".to_owned(),
        "0084000008".to_owned(),
        format!("0082000028{}28", crate::bac_support::REQUEST),
    ];
    let responses = vec![
        "9000".to_owned(),
        format!("{}9000", crate::bac_support::CARD),
        format!("{}9000", crate::bac_support::RESPONSE),
    ];
    let script = Script::new(&commands, &responses)?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    let mut lease = c.begin_protocol(CardProtocol::Bac)?;
    assert!(lease.take_previous()?.is_none());
    assert_eq!(lease.take_previous().err(), Some(R::State));
    let result = establish_bac(
        crate::bac_support::keys()?,
        BacPolicy::Enabled,
        BacRetryPolicy::Never,
        &mut crate::bac_support::FixedRandom::new()?,
        &mut lease.transport(&mut control)?,
    )?;
    assert_eq!(lease.transport(&mut control).err().map(|_| ()), Some(()));
    let c = lease.finish(CardChannel::from_bac(result)?)?;
    assert_eq!(
        c.channel_owner()?.ok_or(TestError::Fixture)?.kind(),
        CardChannelKind::Bac
    );
    assert!(c.snapshot().protected);
    assert!(!record.borrow().wrong);
    c.close(&mut control)?;
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
#[test]
fn missing_selection_or_key_confirmation_cannot_start_a_later_protocol() -> TestResult {
    let script = Script::pairs(&[])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    assert_eq!(
        c.begin_protocol(CardProtocol::Bac).err().map(|v| v.reason),
        Some(R::State)
    );
    assert_eq!(record.borrow().closes, 1);
    let script = Script::pairs(&[("00a4040c07a0000002471001", "9000")])?;
    let record = script.record.clone();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    assert_eq!(
        c.begin_protocol(CardProtocol::ChipAuthentication)
            .err()
            .map(|v| v.reason),
        Some(R::State)
    );
    assert_eq!(record.borrow().closes, 1);
    let row = corpus()?
        .protected
        .into_iter()
        .next()
        .ok_or(TestError::Fixture)?;
    let (mut c, mut control, record) = pace_connection(
        &row,
        &row.commands,
        &row.responses,
        CardCapabilities::short(),
    )?;
    c.select_emrtd(&mut control)?;
    assert_eq!(
        c.begin_protocol(CardProtocol::TerminalAuthentication)
            .err()
            .map(|v| v.reason),
        Some(R::State)
    );
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
#[test]
fn wrong_protocol_transport_and_abandoned_handoffs_close_the_activation() -> TestResult {
    let script = Script::pairs(&[("00a4000c", "9000")])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.reset_to_master(&mut control)?;
    let mut lease = c.begin_protocol(CardProtocol::Pace)?;
    lease.take_previous()?;
    let error = rmrtd_core::chip_authentication::CaTransport::transmit(
        &mut lease.transport(&mut control)?,
        &[0, 0x22, 0x41, 0xa4, 1, 0],
        &mut [0; 258],
    )
    .err();
    assert_eq!(
        error,
        Some(rmrtd_core::chip_authentication::CaTransportErrorReason::Io)
    );
    assert_eq!(record.borrow().commands.len(), 1);
    drop(lease);
    assert_eq!(record.borrow().closes, 1);
    let script = Script::pairs(&[("00a4000c", "9000")])?;
    let record = script.record.clone();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.reset_to_master(&mut control)?;
    drop(c.begin_protocol(CardProtocol::Pace)?);
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
#[test]
fn explicit_close_failure_and_failed_open_are_typed_and_release_once() -> TestResult {
    for opening in [false, true] {
        let mut script = Script::pairs(&[])?;
        script.open_error = opening;
        script.close_error = !opening;
        let record = script.record.clone();
        let mut control = Control::default();
        let error = match CardConnection::open(script, CardCapabilities::short(), &mut control) {
            Ok(c) => c.close(&mut control).err().ok_or(TestError::Fixture)?,
            Err(e) => e,
        };
        assert_eq!(
            error.stage,
            if opening {
                CardStage::Open
            } else {
                CardStage::Close
            }
        );
        assert_eq!(
            error.reason,
            R::Transport(if opening {
                CardTransportErrorReason::Unavailable
            } else {
                CardTransportErrorReason::Delivery
            })
        );
        assert_eq!(record.borrow().closes, 1);
    }
    Ok(())
}
#[test]
fn diagnostic_events_and_snapshots_cannot_render_wire_data() -> TestResult {
    let script = Script::pairs(&[("00a4040c07a0000002471001", "9000")])?;
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    assert_eq!(c.snapshot().state, CardConnectionState::Ready);
    let rendered = format!("{:?} {:?}", control.events, c.snapshot());
    assert!(!rendered.to_lowercase().contains("a0000002471001"));
    assert!(!rendered.contains("9000"));
    assert_eq!(format!("{c:?}"), "CardConnection([REDACTED])");
    Ok(())
}

#[test]
fn a_failed_master_reset_cannot_retain_any_authenticated_channel() -> TestResult {
    for row in corpus()?.protected {
        let commands = [
            row.commands.first().ok_or(TestError::Fixture)?.clone(),
            "00a4000c".to_owned(),
        ];
        let responses = [
            row.responses.first().ok_or(TestError::Fixture)?.clone(),
            "6982".to_owned(),
        ];
        let (mut c, mut control, record) =
            pace_connection(&row, &commands, &responses, CardCapabilities::short())?;
        c.select_emrtd(&mut control)?;
        assert!(c.snapshot().protected);
        assert_eq!(
            c.reset_to_master(&mut control).err().map(|e| e.reason),
            Some(R::Denied(0x6982))
        );
        assert_eq!(c.snapshot().state, CardConnectionState::Closed);
        assert!(!c.snapshot().protected);
        assert!(c.snapshot().scope.is_none());
        assert_eq!(c.channel_owner().err(), Some(R::Closed));
        assert_eq!(record.borrow().closes, 1);
        assert!(!record.borrow().wrong);
    }
    Ok(())
}

#[test]
fn protocol_adapters_preserve_the_original_typed_interruption_reason() -> TestResult {
    let script = Script::pairs(&[("00a4000c", "9000")])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.reset_to_master(&mut control)?;
    let mut lease = c.begin_protocol(CardProtocol::Pace)?;
    lease.take_previous()?;
    control.fail_at = control.checks.checked_add(1);
    let result = rmrtd_core::pace::PaceTransport::transmit(
        &mut lease.transport(&mut control)?,
        &[0, 0x22, 0xc1, 0xa4, 3, 0x80, 1, 1],
        &mut [0; 258],
    );
    assert_eq!(
        result,
        Err(rmrtd_core::pace::PaceTransportErrorReason::Cancelled)
    );
    assert_eq!(
        lease.failure_reason(),
        Some(R::Interrupted(
            rmrtd_core::card_io::CardInterruption::Cancelled
        ))
    );
    assert_eq!(record.borrow().commands.len(), 1);
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
