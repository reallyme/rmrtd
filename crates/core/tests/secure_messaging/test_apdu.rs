// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{TestResult, bytes, session};
use rmrtd_core::{CommandApduView, ExpectedLength, SecureMessagingErrorReason as Reason};
#[test]
fn all_short_and_extended_command_forms_are_consumed_exactly() -> TestResult {
    let cases = [
        ("00a40000", 0, None),
        ("00b0000000", 0, Some(256)),
        ("00b0000001", 0, Some(1)),
        ("00b00000000000", 0, Some(65536)),
        ("00b00000000100", 0, Some(256)),
        ("00a40000021122", 2, None),
        ("00a4000002112200", 2, Some(256)),
        ("00a400000000021122", 2, None),
        ("00a4000000000211220001", 2, Some(1)),
    ];
    for (wire, length, expected) in cases {
        let raw = bytes(wire)?;
        let view = CommandApduView::parse(&raw)?;
        assert_eq!(view.data().len(), length);
        assert_eq!(view.expected_length().map(ExpectedLength::value), expected);
    }
    for wire in [
        "",
        "00",
        "00a400",
        "00a4000000ff",
        "00a4000000000000",
        "00a40000031122",
        "00a400000211220001",
        "00a40000000002112200",
    ] {
        assert!(matches!(
            CommandApduView::parse(&bytes(wire)?),
            Err(Reason::Command)
        ));
    }
    assert!(matches!(
        ExpectedLength::new(0),
        Err(Reason::ExpectedLength)
    ));
    assert!(matches!(
        ExpectedLength::new(65537),
        Err(Reason::ExpectedLength)
    ));
    Ok(())
}
#[test]
fn every_instruction_selects_the_standard_parity_data_object() -> TestResult {
    for ins in u8::MIN..=u8::MAX {
        let mut session = session()?;
        let view = CommandApduView::new([0, ins, 0, 0], b"x", None)?;
        let command = session.wrap_command(view)?;
        assert_eq!(command.encoded()[5], if ins & 1 == 1 { 0x85 } else { 0x87 });
        assert_eq!(command.encoded()[0], 0x0c);
    }
    Ok(())
}
#[test]
fn command_profile_and_oversized_input_fail_closed() -> TestResult {
    for cla in [1, 0x0c, 0x40, 0x80, 0xff] {
        let mut session = session()?;
        assert!(matches!(
            session.wrap_apdu(&[cla, 0xb0, 0, 0, 4]),
            Err(Reason::CommandClass)
        ));
        assert!(session.is_defunct());
    }
    assert!(matches!(
        CommandApduView::new([0, 0xa4, 0, 0], &vec![0; 65536], None),
        Err(Reason::Size)
    ));
    let mut session = session()?;
    assert!(matches!(
        session.wrap_command(CommandApduView::new(
            [0, 0xa4, 0, 0],
            &vec![0; 65535],
            None
        )?),
        Err(Reason::Size)
    ));
    assert!(session.is_defunct());
    Ok(())
}
#[test]
fn no_data_omits_encrypted_object_and_extended_le_is_exact() -> TestResult {
    let mut session = session()?;
    let command = session.wrap_command(CommandApduView::new(
        [0, 0xb0, 0, 0],
        &[],
        Some(ExpectedLength::new(65536)?),
    )?)?;
    let raw = command.encoded();
    assert_eq!(&raw[..7], &[0x0c, 0xb0, 0, 0, 0, 0, 14]);
    assert_eq!(&raw[7..11], &[0x97, 2, 0, 0]);
    assert_eq!(&raw[raw.len() - 2..], &[0, 0]);
    Ok(())
}

#[test]
fn maximum_protected_lc_accepts_only_payloads_that_fit() -> TestResult {
    use rmrtd_core::{
        SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession, SecureMessagingSuite,
    };
    for (suite, size) in [
        (SecureMessagingSuite::Aes128, 65503),
        (SecureMessagingSuite::TripleDes, 65511),
    ] {
        let keys = if suite == SecureMessagingSuite::Aes128 {
            SecureMessagingKeys::new(
                suite,
                &[1; 16],
                &[2; 16],
                &[0; 16],
                SecureMessagingPolicy::ModernOnly,
            )?
        } else {
            super::support::keys(&[0; 8])?
        };
        let mut session = SecureMessagingSession::new(keys);
        let data = vec![0; size];
        let command = session.wrap_command(CommandApduView::new(
            [0, 0xa4, 0, 0],
            &data,
            Some(ExpectedLength::new(65536)?),
        )?)?;
        assert_eq!(command.encoded()[4], 0);
        let count = u16::from_be_bytes([command.encoded()[5], command.encoded()[6]]);
        assert_eq!(
            count,
            if suite == SecureMessagingSuite::Aes128 {
                65523
            } else {
                65531
            }
        );
        assert_eq!(command.encoded().len(), usize::from(count) + 9);
    }
    Ok(())
}
