// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    Control, Protected, Script, TestError, TestResult, corpus, hex, pace_connection,
};
use rmrtd_core::ExpectedLength;
use rmrtd_core::card_io::{
    CardCapabilities, CardCommand, CardConnection, CardConnectionState, CardErrorReason as R,
    CardFile, CardScope, CardStage, CommandDelivery as D, ExchangeRecovery as E, FileAddressing,
    FileExtent,
};
#[test]
fn independent_encodings_cover_every_short_extended_length_boundary() -> TestResult {
    let corpus = corpus()?;
    assert_eq!(corpus.encodings.len(), 64);
    for row in corpus.encodings {
        let data = hex(&row.data)?;
        let command = CardCommand::new(
            [0, 0x2a, 0, 0xbe],
            &data,
            row.expected.map(ExpectedLength::new).transpose()?,
            E::Never,
            D::Single,
        )?;
        assert_eq!(
            command.encoded()?.as_slice(),
            hex(&row.encoded)?,
            "{}",
            row.id
        );
    }
    Ok(())
}
#[test]
fn corrected_length_and_get_response_preserve_all_plaintext_chunks() -> TestResult {
    let script = Script::pairs(&[
        ("00b0000004", "6c02"),
        ("00b0000002", "aabb6102"),
        ("00c0000002", "ccdd9000"),
    ])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut connection = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(4)?),
        E::ReadOnly,
        D::Single,
    )?;
    let response = connection.exchange(&command, &mut control)?;
    assert_eq!(response.data(), hex("aabbccdd")?);
    assert!(response.status().is_success());
    assert_eq!(record.borrow().commands.len(), 3);
    assert!(!record.borrow().wrong);
    connection.close(&mut control)?;
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
#[test]
fn zero_remaining_status_means_256_and_empty_continuations_are_bounded() -> TestResult {
    let mut payload = vec![0x42; 256];
    payload.extend_from_slice(&[0x90, 0]);
    let script = Script::new(
        &["00b0000000".to_owned(), "00c0000000".to_owned()],
        &["6100".to_owned(), hex::encode(payload)],
    )?;
    let mut control = Control::default();
    let mut connection = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(256)?),
        E::ReadOnly,
        D::Single,
    )?;
    assert_eq!(
        connection.exchange(&command, &mut control)?.data(),
        &[0x42; 256]
    );
    let script = Script::pairs(&[("00b0000001", "6100"), ("00c0000001", "6100")])?;
    let record = script.record.clone();
    let caps = CardCapabilities::new(261, 258, false, false, 220, 2)?;
    let mut connection = CardConnection::open(script, caps, &mut control)?;
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(1)?),
        E::ReadOnly,
        D::Single,
    )?;
    assert_eq!(
        connection
            .exchange(&command, &mut control)
            .err()
            .map(|v| v.reason),
        Some(R::Budget)
    );
    assert_eq!(record.borrow().commands.len(), 2);
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
#[test]
fn retries_are_read_only_once_and_never_replay_authentication() -> TestResult {
    for (raw, header, data) in [
        ("00820000010104", [0, 0x82, 0, 0], &[1][..]),
        ("0084000004", [0, 0x84, 0, 0], &[][..]),
    ] {
        let script = Script::pairs(&[(raw, "6c02")])?;
        let record = script.record.clone();
        let mut control = Control::default();
        let mut connection = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
        let command = CardCommand::new(
            header,
            data,
            Some(ExpectedLength::new(4)?),
            E::ReadOnly,
            D::Single,
        )?;
        assert_eq!(
            connection
                .exchange(&command, &mut control)
                .err()
                .map(|v| v.reason),
            Some(R::Denied(0x6c02))
        );
        assert_eq!(record.borrow().commands.len(), 1);
    }
    let script = Script::pairs(&[("00b0000004", "6c02"), ("00b0000002", "6c01")])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    let cmd = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(4)?),
        E::ReadOnly,
        D::Single,
    )?;
    assert_eq!(
        c.exchange(&cmd, &mut control).err().map(|v| v.reason),
        Some(R::Denied(0x6c01))
    );
    assert_eq!(record.borrow().commands.len(), 2);
    Ok(())
}
#[test]
fn explicit_command_chaining_requires_empty_intermediate_acknowledgements() -> TestResult {
    let rows = [
        ("102a00be03010203", "9000"),
        ("102a00be03040506", "9000"),
        ("002a00be0107", "9000"),
    ];
    for failing in [false, true] {
        let mut script = Script::pairs(&rows)?;
        let record = script.record.clone();
        if failing {
            script.replies[0] = hex("016100")?;
        }
        let mut control = Control::default();
        let caps = CardCapabilities::new(261, 258, false, true, 3, 10)?;
        let mut c = CardConnection::open(script, caps, &mut control)?;
        let command = CardCommand::new(
            [0, 0x2a, 0, 0xbe],
            &[1, 2, 3, 4, 5, 6, 7],
            None,
            E::Never,
            D::IndicatedChaining,
        )?;
        let result = c.exchange(&command, &mut control);
        if failing {
            assert!(result.is_err());
            assert_eq!(record.borrow().commands.len(), 1);
        } else {
            assert!(result?.status().is_success());
            assert_eq!(record.borrow().commands.len(), 3);
        }
        assert!(!record.borrow().wrong);
    }
    Ok(())
}
#[test]
fn counts_cancellation_and_disconnect_cannot_leave_a_reusable_connection() -> TestResult {
    for count in [0, 1, 259, usize::MAX] {
        let mut script = Script::pairs(&[("00b0000001", "019000")])?;
        script.reported = Some(count);
        let record = script.record.clone();
        let mut control = Control::default();
        let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
        let command = CardCommand::new(
            [0, 0xb0, 0, 0],
            &[],
            Some(ExpectedLength::new(1)?),
            E::ReadOnly,
            D::Single,
        )?;
        assert!(c.exchange(&command, &mut control).is_err());
        assert_eq!(c.snapshot().state, CardConnectionState::Closed);
        assert_eq!(record.borrow().closes, 1);
        assert!(c.exchange(&command, &mut control).is_err());
        assert_eq!(record.borrow().commands.len(), 1);
    }
    for at in 1..=4 {
        let script = Script::pairs(&[("00b0000001", "019000")])?;
        let record = script.record.clone();
        let mut control = Control {
            fail_at: Some(at),
            ..Control::default()
        };
        if let Ok(mut c) = CardConnection::open(script, CardCapabilities::short(), &mut control) {
            let command = CardCommand::new(
                [0, 0xb0, 0, 0],
                &[],
                Some(ExpectedLength::new(1)?),
                E::ReadOnly,
                D::Single,
            )?;
            assert!(c.exchange(&command, &mut control).is_err());
            assert_eq!(c.snapshot().state, CardConnectionState::Closed);
        }
        assert_eq!(record.borrow().closes, 1);
    }
    Ok(())
}
#[test]
fn all_four_cipher_suites_use_continuing_authenticated_recovery_and_odd_ins() -> TestResult {
    let corpus = corpus()?;
    assert_eq!(corpus.protected.len(), 4);
    for row in corpus.protected {
        exercise_protected_recovery(&row, &row.responses)?;
        let repeated_status = row
            .responses
            .iter()
            .zip(&row.plain_responses)
            .map(|(protected, plain)| replace_response_trailer(protected, plain))
            .collect::<Result<Vec<_>, _>>()?;
        assert_ne!(repeated_status, row.responses);
        exercise_protected_recovery(&row, &repeated_status)?;
    }
    Ok(())
}

fn replace_response_trailer(protected: &str, plain: &str) -> Result<String, TestError> {
    let data_end = protected.len().checked_sub(4).ok_or(TestError::Fixture)?;
    let status_start = plain.len().checked_sub(4).ok_or(TestError::Fixture)?;
    let mut output = protected
        .get(..data_end)
        .ok_or(TestError::Fixture)?
        .to_owned();
    output.push_str(plain.get(status_start..).ok_or(TestError::Fixture)?);
    Ok(output)
}

fn exercise_protected_recovery(row: &Protected, responses: &[String]) -> TestResult {
    assert_eq!(row.plain_commands.len(), 12);
    assert_eq!(row.plain_responses.len(), 12);
    assert!(row.suite < 4);
    let caps = CardCapabilities::new(261, 258, false, true, 3, 64)?;
    let (mut c, mut control, record) = pace_connection(row, &row.commands, responses, caps)?;
    c.select_emrtd(&mut control)?;
    let target = CardFile::new(
        CardScope::Emrtd,
        0x101,
        Some(1),
        FileExtent::Fixed { length: 32771 },
    )?;
    assert_eq!(
        c.open_file(target, 32771, FileAddressing::FileIdentifier, &mut control)?,
        32771
    );
    let mut end = [0; 3];
    assert_eq!(c.read_file(32768, &mut end, &mut control)?, 3);
    assert_eq!(end, [0xaa, 0xbb, 0xcc]);
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(4)?),
        E::ReadOnly,
        D::Single,
    )?;
    assert_eq!(
        c.exchange(&command, &mut control)?.data(),
        [0xaa, 0xbb, 0xcc, 0xdd]
    );
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(256)?),
        E::ReadOnly,
        D::Single,
    )?;
    assert_eq!(
        c.exchange(&command, &mut control)?.data(),
        (0u8..=255).collect::<Vec<_>>()
    );
    let command = CardCommand::new(
        [0, 0x2a, 0, 0xbe],
        &[1, 2, 3, 4, 5, 6, 7],
        None,
        E::Never,
        D::IndicatedChaining,
    )?;
    assert!(c.exchange(&command, &mut control)?.status().is_success());
    assert!(!record.borrow().wrong);
    assert_eq!(record.borrow().commands.len(), 18);
    c.close(&mut control)?;
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}

#[test]
fn authenticated_file_errors_remain_command_statuses_and_keep_the_counter_in_sync() -> TestResult {
    let row = corpus()?
        .protected
        .into_iter()
        .find(|row| row.suite == 1)
        .ok_or(TestError::Fixture)?;
    let commands = row.commands.get(..2).ok_or(TestError::Fixture)?;
    let next = row.responses.get(1).ok_or(TestError::Fixture)?;
    // The retained OpenSSL card-I/O generator computes these DO99 MACs
    // with the vector's AES-128 session key at SSC 2.
    for (status, response) in [
        (0x6a82, "99026a828e087ce6b1a1343174426a82"),
        (0x6982, "990269828e08fd63e959c3e744fe6982"),
    ] {
        let responses = [response.to_owned(), next.clone()];
        let (mut card, mut control, record) =
            pace_connection(&row, commands, &responses, CardCapabilities::short())?;
        let select = CardCommand::new(
            [0, 0xa4, 4, 0x0c],
            &[0xa0, 0, 0, 2, 0x47, 0x10, 1],
            None,
            E::Never,
            D::Single,
        )?;
        assert_eq!(
            card.exchange(&select, &mut control)?.status().word(),
            status
        );
        assert!(card.snapshot().protected);
        let next_select = CardCommand::new([0, 0xa4, 2, 0x0c], &[1, 1], None, E::Never, D::Single)?;
        assert!(
            card.exchange(&next_select, &mut control)?
                .status()
                .is_success()
        );
        assert!(!record.borrow().wrong);
        card.close(&mut control)?;
    }
    Ok(())
}

#[test]
fn plain_outer_status_cannot_trigger_a_protected_retry() -> TestResult {
    for row in corpus()?.protected {
        let mismatched = replace_response_trailer(&row.responses[0], "6982")?;
        for outer in ["6c00", "6700", "6982", "9000", mismatched.as_str()] {
            let mut responses = row.responses.clone();
            responses[0] = outer.to_owned();
            let (mut c, mut control, record) =
                pace_connection(&row, &row.commands, &responses, CardCapabilities::short())?;
            let error = c
                .select_emrtd(&mut control)
                .err()
                .ok_or(TestError::Fixture)?;
            assert_eq!(error.stage, CardStage::Select);
            assert_eq!(
                error.reason,
                R::SecureMessaging(rmrtd_core::SecureMessagingErrorReason::ResponseAuthentication)
            );
            assert_eq!(record.borrow().commands.len(), 7);
            assert_eq!(record.borrow().closes, 1);
            assert!(!c.snapshot().protected);
        }
    }
    Ok(())
}

#[test]
fn physical_le_and_advertised_extended_limits_reject_oversized_delivery() -> TestResult {
    let script = Script::pairs(&[("00b0000001", "01029000")])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let caps = CardCapabilities::new(65544, 65538, true, false, 220, 64)?;
    let mut c = CardConnection::open(script, caps, &mut control)?;
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(1)?),
        E::Never,
        D::Single,
    )?;
    assert_eq!(
        c.exchange(&command, &mut control).err().map(|v| v.reason),
        Some(R::Bounds)
    );
    assert_eq!(record.borrow().closes, 1);
    let script = Script::pairs(&[])?;
    let record = script.record.clone();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    let command = CardCommand::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(257)?),
        E::Never,
        D::Single,
    )?;
    assert_eq!(
        c.exchange(&command, &mut control).err().map(|v| v.reason),
        Some(R::Unsupported)
    );
    assert!(record.borrow().commands.is_empty());
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}

#[test]
fn an_explicit_chain_bit_cannot_bypass_peer_capability_validation() -> TestResult {
    let script = Script::pairs(&[])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    let command = CardCommand::new([0x10, 0x2a, 0, 0xbe], &[1], None, E::Never, D::Single)?;
    assert_eq!(
        c.exchange(&command, &mut control).err().map(|v| v.reason),
        Some(R::Unsupported)
    );
    assert!(record.borrow().commands.is_empty());
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
