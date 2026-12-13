// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    DES_ENC, DES_MAC, READ, READ_RESPONSE, SELECT, SELECT_PROTECTED, SELECT_RESPONSE, SSC,
    TestResult, awaiting, bytes, keys, session,
};
use rmrtd_core::{
    SecureMessagingErrorReason as Reason, SecureMessagingKeys, SecureMessagingPolicy,
    SecureMessagingResponse, SecureMessagingSession, SecureMessagingSuite, WrappedCommand,
};
#[test]
fn command_response_alternation_and_replay_are_enforced() -> TestResult {
    let mut fresh = session()?;
    assert!(matches!(
        fresh.unwrap_response(&bytes(SELECT_RESPONSE)?),
        Err(Reason::Sequence)
    ));
    assert!(fresh.is_defunct());
    let mut pending = session()?;
    pending.wrap_apdu(&bytes(SELECT)?)?;
    assert!(matches!(
        pending.wrap_apdu(&bytes(SELECT)?),
        Err(Reason::Sequence)
    ));
    assert!(pending.is_defunct());
    let mut complete = session()?;
    complete.wrap_apdu(&bytes(SELECT)?)?;
    complete.unwrap_response(&bytes(SELECT_RESPONSE)?)?;
    assert!(matches!(
        complete.unwrap_response(&bytes(SELECT_RESPONSE)?),
        Err(Reason::Sequence)
    ));
    assert!(complete.is_defunct());
    assert!(matches!(
        complete.wrap_apdu(&[]),
        Err(Reason::SessionDefunct)
    ));
    Ok(())
}
#[test]
fn counters_never_wrap_and_response_overflow_destroys_keys() -> TestResult {
    for suite in [
        SecureMessagingSuite::TripleDes,
        SecureMessagingSuite::Aes128,
    ] {
        let (enc, mac, width) = if suite == SecureMessagingSuite::TripleDes {
            (bytes(DES_ENC)?, bytes(DES_MAC)?, 8)
        } else {
            (vec![1; 16], vec![2; 16], 16)
        };
        let mut exhausted = SecureMessagingSession::new(SecureMessagingKeys::new(
            suite,
            &enc,
            &mac,
            &vec![0xff; width],
            SecureMessagingPolicy::AllowTripleDes,
        )?);
        assert!(matches!(
            exhausted.wrap_apdu(&bytes(READ)?),
            Err(Reason::CounterOverflow)
        ));
        assert!(matches!(
            exhausted.expose_counter(),
            Err(Reason::SessionDefunct)
        ));
        let mut initial = vec![0xff; width];
        initial[width - 1] = 0xfe;
        let mut last = SecureMessagingSession::new(SecureMessagingKeys::new(
            suite,
            &enc,
            &mac,
            &initial,
            SecureMessagingPolicy::AllowTripleDes,
        )?);
        last.wrap_apdu(&bytes(READ)?)?;
        assert!(matches!(
            last.unwrap_response(&bytes(READ_RESPONSE)?),
            Err(Reason::CounterOverflow)
        ));
        assert!(last.is_defunct());
    }
    Ok(())
}
#[test]
fn explicit_cancellation_and_every_failure_prevent_key_reuse() -> TestResult {
    let mut session = awaiting()?;
    session.terminate();
    session.terminate();
    assert!(matches!(session.suite(), Err(Reason::SessionDefunct)));
    assert!(matches!(
        session.unwrap_response(&bytes(READ_RESPONSE)?),
        Err(Reason::SessionDefunct)
    ));
    assert!(matches!(
        session.restart(keys(&bytes(SSC)?)?),
        Err(Reason::SessionDefunct)
    ));
    let mut malformed = super::support::session()?;
    assert!(matches!(malformed.wrap_apdu(&[0]), Err(Reason::Command)));
    assert!(malformed.is_defunct());
    Ok(())
}
#[test]
fn restart_requires_old_response_completion_and_fresh_keys() -> TestResult {
    let mut pending = session()?;
    pending.wrap_apdu(&bytes(SELECT)?)?;
    assert!(matches!(
        pending.restart(keys(&bytes(SSC)?)?),
        Err(Reason::Sequence)
    ));
    assert!(pending.is_defunct());
    let mut complete = session()?;
    complete.wrap_apdu(&bytes(SELECT)?)?;
    complete.unwrap_response(&bytes(SELECT_RESPONSE)?)?;
    assert!(matches!(
        complete.restart(keys(&bytes(SSC)?)?),
        Err(Reason::KeyReuse)
    ));
    assert!(complete.is_defunct());
    let mut complete = session()?;
    complete.wrap_apdu(&bytes(SELECT)?)?;
    complete.unwrap_response(&bytes(SELECT_RESPONSE)?)?;
    complete.restart(SecureMessagingKeys::new(
        SecureMessagingSuite::Aes128,
        &[3; 16],
        &[4; 16],
        &[0; 16],
        SecureMessagingPolicy::ModernOnly,
    )?)?;
    assert_eq!(complete.suite()?, SecureMessagingSuite::Aes128);
    assert_eq!(complete.expose_counter()?, &[0; 16]);
    complete.wrap_apdu(&bytes(READ)?)?;
    assert_eq!(complete.expose_counter()?, &1_u128.to_be_bytes());
    Ok(())
}
#[test]
fn key_and_counter_profiles_reject_ambiguous_material() -> TestResult {
    for suite in [
        SecureMessagingSuite::Aes128,
        SecureMessagingSuite::Aes192,
        SecureMessagingSuite::Aes256,
    ] {
        let size = match suite {
            SecureMessagingSuite::Aes128 => 16,
            SecureMessagingSuite::Aes192 => 24,
            _ => 32,
        };
        for invalid in [0, 1, 15, 17, 23, 25, 31, 33] {
            assert!(matches!(
                SecureMessagingKeys::new(
                    suite,
                    &vec![1; invalid],
                    &vec![2; size],
                    &[0; 16],
                    SecureMessagingPolicy::ModernOnly
                ),
                Err(Reason::Key)
            ));
            assert!(matches!(
                SecureMessagingKeys::new(
                    suite,
                    &vec![1; size],
                    &vec![2; invalid],
                    &[0; 16],
                    SecureMessagingPolicy::ModernOnly
                ),
                Err(Reason::Key)
            ));
        }
        for width in [0, 1, 8, 15, 17, 32] {
            assert!(matches!(
                SecureMessagingKeys::new(
                    suite,
                    &vec![1; size],
                    &vec![2; size],
                    &vec![0; width],
                    SecureMessagingPolicy::ModernOnly
                ),
                Err(Reason::CounterLength)
            ));
        }
    }
    let mut wrong = bytes(DES_ENC)?;
    wrong[16] ^= 2;
    assert!(matches!(
        SecureMessagingKeys::new(
            SecureMessagingSuite::TripleDes,
            &wrong,
            &bytes(DES_MAC)?,
            &[0; 8],
            SecureMessagingPolicy::AllowTripleDes
        ),
        Err(Reason::Key)
    ));
    Ok(())
}
#[test]
fn keys_results_and_sessions_have_erasing_owners_and_redacted_debug() -> TestResult {
    fn erased<T: zeroize::ZeroizeOnDrop>() {}
    erased::<SecureMessagingKeys>();
    erased::<SecureMessagingSession>();
    erased::<WrappedCommand>();
    erased::<SecureMessagingResponse>();
    let keys = keys(&bytes(SSC)?)?;
    assert_eq!(format!("{keys:?}"), "SecureMessagingKeys([REDACTED])");
    let mut session = SecureMessagingSession::new(keys);
    let command = session.wrap_apdu(&bytes(SELECT)?)?;
    assert_eq!(command.encoded(), bytes(SELECT_PROTECTED)?);
    assert_eq!(format!("{command:?}"), "WrappedCommand([REDACTED])");
    let response = session.unwrap_response(&bytes(SELECT_RESPONSE)?)?;
    assert_eq!(
        format!("{response:?}"),
        "SecureMessagingResponse([REDACTED])"
    );
    assert_eq!(format!("{session:?}"), "SecureMessagingSession([REDACTED])");
    Ok(())
}
#[test]
fn session_derivation_uses_agreement_material_and_starts_at_zero() -> TestResult {
    use rmrtd_crypto::primitives::SecretBytes;
    let secret = SecretBytes::from_slice(&bytes("0036d272f5c350acac50c3f572d23600")?)
        .map_err(Reason::from)?;
    let keys = SecureMessagingKeys::derive(
        &secret,
        SecureMessagingSuite::TripleDes,
        SecureMessagingPolicy::AllowTripleDes,
    )?;
    let mut session = SecureMessagingSession::new(keys);
    assert_eq!(session.expose_counter()?, &[0; 8]);
    let fresh = super::support::keys(&[0; 8])?;
    let mut expected = SecureMessagingSession::new(fresh);
    assert_eq!(
        session.wrap_apdu(&bytes(SELECT)?)?.encoded(),
        expected.wrap_apdu(&bytes(SELECT)?)?.encoded()
    );
    Ok(())
}
