// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{FixedRandom, REQUEST, ScriptedCard, TestResult, bytes, keys};
use rmrtd_core::bac::{
    BacErrorReason, BacPolicy, BacRetryPolicy, BacStage, BacTransportErrorReason, establish_bac,
};

fn run(
    card: &mut ScriptedCard,
    retry: BacRetryPolicy,
) -> Result<rmrtd_core::bac::BacSession, super::support::TestError> {
    Ok(establish_bac(
        keys()?,
        BacPolicy::Enabled,
        retry,
        &mut FixedRandom::new()?,
        card,
    )?)
}
#[test]
fn appendix_d_complete_apdu_exchange() -> TestResult {
    let mut card = ScriptedCard::new()?;
    let _session = run(&mut card, BacRetryPolicy::Never)?;
    assert_eq!(card.commands[0], bytes("0084000008")?);
    assert_eq!(card.commands[1], bytes(&format!("0082000028{REQUEST}28"))?);
    assert_eq!(card.commands.len(), 2);
    Ok(())
}
#[test]
fn policy_blocks_transport_and_entropy() -> TestResult {
    let mut card = ScriptedCard::new()?;
    let mut rng = FixedRandom::new()?;
    assert!(matches!(
        establish_bac(
            keys()?,
            BacPolicy::Disabled,
            BacRetryPolicy::Never,
            &mut rng,
            &mut card
        ),
        Err(BacErrorReason::Policy)
    ));
    assert!(card.commands.is_empty());
    assert_eq!(rng.calls, 0);
    Ok(())
}
#[test]
fn denied_status_is_checked_even_with_valid_length_data() -> TestResult {
    for stage in [BacStage::Challenge, BacStage::MutualAuthentication] {
        for sw in [0x6300_u16, 0x6982, 0x6A82, 0x6108] {
            let mut card = ScriptedCard::new()?;
            let index = usize::from(stage == BacStage::MutualAuthentication);
            let reply = &mut card.replies[index];
            let length = reply.len();
            reply[length - 2..].copy_from_slice(&sw.to_be_bytes());
            let error = run(&mut card, BacRetryPolicy::CorrectedLeOnce);
            assert!(
                matches!(error, Err(super::support::TestError::Bac(BacErrorReason::Denied { stage: s, status_word })) if s == stage && status_word == sw)
            );
            assert_eq!(card.commands.len(), index + 1);
        }
    }
    Ok(())
}
#[test]
fn malformed_oversized_and_dishonest_transport_lengths_are_rejected() -> TestResult {
    for size in [0, 1, 2, 9, 11, 41, 43, 1024, usize::MAX] {
        let mut card = ScriptedCard::new()?;
        card.reported = Some(size);
        assert!(matches!(
            run(&mut card, BacRetryPolicy::Never),
            Err(super::support::TestError::Bac(_))
        ));
        assert_eq!(card.commands.len(), 1);
    }
    for length in [0, 1, 2, 39, 40, 41, 43] {
        let mut card = ScriptedCard::new()?;
        card.replies[1] = vec![0; length];
        if length >= 2 {
            card.replies[1][length - 2..].copy_from_slice(&[0x90, 0]);
        }
        assert!(matches!(
            run(&mut card, BacRetryPolicy::Never),
            Err(super::support::TestError::Bac(BacErrorReason::Length))
        ));
    }
    Ok(())
}
#[test]
fn corrected_le_is_opt_in_bounded_and_preserves_authentication_data() -> TestResult {
    let mut card = ScriptedCard::new()?;
    card.replies.insert(1, vec![0x6C, 0]);
    let _ = run(&mut card, BacRetryPolicy::CorrectedLeOnce)?;
    assert_eq!(card.commands.len(), 3);
    assert_eq!(&card.commands[1][..45], &card.commands[2][..45]);
    assert_eq!(card.commands[2][45], 0);
    let mut card = ScriptedCard::new()?;
    card.replies.insert(0, vec![0x6C, 8]);
    let _ = run(&mut card, BacRetryPolicy::CorrectedLeOnce)?;
    assert_eq!(card.commands[0], card.commands[1]);
    for retry in [BacRetryPolicy::Never, BacRetryPolicy::CorrectedLeOnce] {
        let mut card = ScriptedCard::new()?;
        card.replies = vec![vec![0x6C, 8], vec![0x6C, 8]];
        assert!(matches!(
            run(&mut card, retry),
            Err(super::support::TestError::Bac(BacErrorReason::Denied {
                status_word: 0x6C08,
                ..
            }))
        ));
        assert_eq!(
            card.commands.len(),
            if retry == BacRetryPolicy::Never { 1 } else { 2 }
        );
    }
    let mut card = ScriptedCard::new()?;
    card.replies[0] = vec![0, 0x6C, 8];
    assert!(matches!(
        run(&mut card, BacRetryPolicy::CorrectedLeOnce),
        Err(super::support::TestError::Bac(
            BacErrorReason::Denied { .. }
        ))
    ));
    assert_eq!(card.commands.len(), 1);
    Ok(())
}
#[test]
fn cancellation_disconnect_and_rng_failure_abort_without_replay() -> TestResult {
    for reason in [
        BacTransportErrorReason::Cancelled,
        BacTransportErrorReason::Disconnected,
        BacTransportErrorReason::Io,
    ] {
        for (attempt, stage) in [
            (1, BacStage::Challenge),
            (2, BacStage::MutualAuthentication),
        ] {
            let mut card = ScriptedCard::new()?;
            card.failure = Some(reason);
            card.failure_at = Some(attempt);
            assert!(
                matches!(run(&mut card, BacRetryPolicy::CorrectedLeOnce), Err(super::support::TestError::Bac(BacErrorReason::Transport { stage: found_stage, reason: found })) if found == reason && found_stage == stage)
            );
            assert_eq!(card.commands.len(), attempt);
        }
    }
    let mut card = ScriptedCard::new()?;
    let mut rng = FixedRandom::new()?;
    rng.fail_at = Some(2);
    assert!(matches!(
        establish_bac(
            keys()?,
            BacPolicy::Enabled,
            BacRetryPolicy::Never,
            &mut rng,
            &mut card
        ),
        Err(BacErrorReason::Random)
    ));
    assert_eq!(card.commands.len(), 1);
    Ok(())
}
