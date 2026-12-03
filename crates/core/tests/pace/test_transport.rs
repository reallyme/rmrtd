// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    Case, FixedRandom, TestErrorReason, TestResult, bytes, case, matrix, rejected,
};
use rmrtd_core::pace::{
    MAX_PACE_RESPONSE_BYTES, PaceErrorReason, PaceStage, PaceTransport, PaceTransportErrorReason,
    establish_pace,
};
use rmrtd_core::{
    SecureMessagingErrorReason, SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession,
    SecureMessagingSuite,
};
use serde::Deserialize;

const STAGES: [PaceStage; 5] = [
    PaceStage::Select,
    PaceStage::Nonce,
    PaceStage::Mapping,
    PaceStage::Agreement,
    PaceStage::Authentication,
];
enum Failure {
    Transport(PaceTransportErrorReason),
    Length(usize),
}
struct Card {
    commands: Vec<Vec<u8>>,
    responses: Vec<Vec<u8>>,
    calls: usize,
    failure: Option<(usize, Failure)>,
}
impl Card {
    fn new(row: &Case) -> Result<Self, TestErrorReason> {
        Ok(Self {
            commands: row
                .commands
                .iter()
                .map(|s| bytes(s))
                .collect::<Result<_, _>>()?,
            responses: row
                .responses
                .iter()
                .map(|s| bytes(s))
                .collect::<Result<_, _>>()?,
            calls: 0,
            failure: None,
        })
    }
}
impl PaceTransport for Card {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, PaceTransportErrorReason> {
        let index = self.calls;
        self.calls = self
            .calls
            .checked_add(1)
            .ok_or(PaceTransportErrorReason::Io)?;
        assert_eq!(self.commands.get(index).map(Vec::as_slice), Some(command));
        assert_eq!(response.len(), MAX_PACE_RESPONSE_BYTES);
        if let Some((at, failure)) = self.failure.as_ref()
            && *at == index
        {
            // Exercise cleanup even when a transport partially writes before failing.
            response.fill(0xa5);
            return match failure {
                Failure::Transport(reason) => Err(*reason),
                Failure::Length(length) => Ok(*length),
            };
        }
        let value = self
            .responses
            .get(index)
            .ok_or(PaceTransportErrorReason::Io)?;
        response
            .get_mut(..value.len())
            .ok_or(PaceTransportErrorReason::Io)?
            .copy_from_slice(value);
        Ok(value.len())
    }
}

#[test]
fn plaintext_driver_sends_exactly_five_commands_and_hands_off_a_zero_counter() -> TestResult {
    let row = case("icao_g1")?;
    let mut card = Card::new(&row)?;
    let result = establish_pace(&mut card, &mut FixedRandom::new(&row)?, row.start()?, None)?;
    let (channel, cam, authorities) = result.into_parts();
    assert_eq!(card.calls, 5);
    assert_eq!(channel.expose_counter()?, &[0; 16]);
    assert!(cam.is_none());
    assert!(authorities.current().is_none());
    Ok(())
}

#[test]
fn disconnect_cancellation_and_io_fail_at_each_stage_without_retries() -> TestResult {
    let row = case("icao_g1")?;
    for (index, stage) in STAGES.into_iter().enumerate() {
        for reason in [
            PaceTransportErrorReason::Disconnected,
            PaceTransportErrorReason::Cancelled,
            PaceTransportErrorReason::Io,
        ] {
            let mut card = Card::new(&row)?;
            card.failure = Some((index, Failure::Transport(reason)));
            rejected(
                establish_pace(&mut card, &mut FixedRandom::new(&row)?, row.start()?, None),
                stage,
                PaceErrorReason::Transport(reason),
            );
            assert_eq!(
                card.calls,
                index.checked_add(1).ok_or(TestErrorReason::Fixture)?
            );
        }
    }
    Ok(())
}

#[test]
fn impossible_transport_counts_are_rejected_before_slicing_at_every_stage() -> TestResult {
    let row = case("icao_g1")?;
    for (index, stage) in STAGES.into_iter().enumerate() {
        for length in [
            0,
            1,
            MAX_PACE_RESPONSE_BYTES
                .checked_add(1)
                .ok_or(TestErrorReason::Fixture)?,
            usize::MAX,
        ] {
            let mut card = Card::new(&row)?;
            card.failure = Some((index, Failure::Length(length)));
            rejected(
                establish_pace(&mut card, &mut FixedRandom::new(&row)?, row.start()?, None),
                stage,
                PaceErrorReason::Length,
            );
            assert_eq!(
                card.calls,
                index.checked_add(1).ok_or(TestErrorReason::Fixture)?
            );
        }
    }
    Ok(())
}

#[test]
fn status_denials_and_entropy_failure_stop_the_exchange_without_resending() -> TestResult {
    let row = case("icao_g1")?;
    for (index, stage) in STAGES.into_iter().enumerate() {
        for status in [0x6c20_u16, 0x63c2, 0x6982] {
            let mut card = Card::new(&row)?;
            *card
                .responses
                .get_mut(index)
                .ok_or(TestErrorReason::Fixture)? = status.to_be_bytes().to_vec();
            rejected(
                establish_pace(&mut card, &mut FixedRandom::new(&row)?, row.start()?, None),
                stage,
                PaceErrorReason::Denied(status),
            );
            assert_eq!(
                card.calls,
                index.checked_add(1).ok_or(TestErrorReason::Fixture)?
            );
        }
    }
    for (call, stage, transmissions) in [(1, PaceStage::Mapping, 2), (2, PaceStage::Mapping, 3)] {
        let mut rng = FixedRandom::new(&row)?;
        rng.fail_at = Some(call);
        let mut card = Card::new(&row)?;
        rejected(
            establish_pace(&mut card, &mut rng, row.start()?, None),
            stage,
            PaceErrorReason::Random,
        );
        assert_eq!(card.calls, transmissions);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestartCorpus {
    schema_version: u8,
    data_class: String,
    cases: Vec<Restart>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restart {
    case_id: String,
    suite: u8,
    old_encryption: String,
    old_authentication: String,
    commands: Vec<String>,
    responses: Vec<String>,
    invalid_token_response: String,
    fresh_command: String,
}
impl Restart {
    fn channel(&self) -> Result<SecureMessagingSession, TestErrorReason> {
        let (suite, width) = match self.suite {
            0 => (SecureMessagingSuite::TripleDes, 8),
            1 => (SecureMessagingSuite::Aes128, 16),
            2 => (SecureMessagingSuite::Aes192, 16),
            3 => (SecureMessagingSuite::Aes256, 16),
            _ => return Err(TestErrorReason::Fixture),
        };
        Ok(SecureMessagingSession::new(SecureMessagingKeys::new(
            suite,
            &bytes(&self.old_encryption)?,
            &bytes(&self.old_authentication)?,
            &[0; 16][..width],
            SecureMessagingPolicy::AllowTripleDes,
        )?))
    }
    fn row(&self) -> Result<Case, TestErrorReason> {
        if self.case_id == "icao_g1" {
            case(&self.case_id)
        } else {
            matrix()?
                .cases
                .into_iter()
                .find(|row| row.id == self.case_id)
                .ok_or(TestErrorReason::Fixture)
        }
    }
    fn card(&self) -> Result<Card, TestErrorReason> {
        Ok(Card {
            commands: self
                .commands
                .iter()
                .map(|s| bytes(s))
                .collect::<Result<_, _>>()?,
            responses: self
                .responses
                .iter()
                .map(|s| bytes(s))
                .collect::<Result<_, _>>()?,
            calls: 0,
            failure: None,
        })
    }
}
fn restarts() -> Result<Vec<Restart>, TestErrorReason> {
    let corpus: RestartCorpus = serde_json::from_str(include_str!(
        "../../../../vectors/pace/protected_restart.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_protocol_vectors");
    assert_eq!(corpus.cases.len(), 4);
    Ok(corpus.cases)
}

#[test]
fn protected_restart_authenticates_every_old_response_before_installing_fresh_keys() -> TestResult {
    for fixture in restarts()? {
        let row = fixture.row()?;
        let mut card = fixture.card()?;
        let result = establish_pace(
            &mut card,
            &mut FixedRandom::new(&row)?,
            row.start()?,
            Some(fixture.channel()?),
        )?;
        let (mut channel, cam, _) = result.into_parts();
        assert_eq!(card.calls, 5);
        assert!(cam.is_none());
        assert!(channel.expose_counter()?.iter().all(|byte| *byte == 0));
        assert_eq!(
            channel.wrap_apdu(&bytes("00b0000004")?)?.encoded(),
            bytes(&fixture.fresh_command)?
        );
    }
    Ok(())
}

#[test]
fn protected_restart_never_hands_off_on_failed_old_mac_or_new_mutual_token() -> TestResult {
    for fixture in restarts()? {
        let row = fixture.row()?;
        let mut card = fixture.card()?;
        *card.responses.get_mut(4).ok_or(TestErrorReason::Fixture)? =
            bytes(&fixture.invalid_token_response)?;
        rejected(
            establish_pace(
                &mut card,
                &mut FixedRandom::new(&row)?,
                row.start()?,
                Some(fixture.channel()?),
            ),
            PaceStage::Authentication,
            PaceErrorReason::Authentication,
        );
        assert_eq!(card.calls, 5);
        for (index, stage) in STAGES.into_iter().enumerate() {
            let mut card = fixture.card()?;
            let raw = card
                .responses
                .get_mut(index)
                .ok_or(TestErrorReason::Fixture)?;
            let mac_last = raw.len().checked_sub(3).ok_or(TestErrorReason::Fixture)?;
            *raw.get_mut(mac_last).ok_or(TestErrorReason::Fixture)? ^= 1;
            rejected(
                establish_pace(
                    &mut card,
                    &mut FixedRandom::new(&row)?,
                    row.start()?,
                    Some(fixture.channel()?),
                ),
                stage,
                PaceErrorReason::SecureMessaging(
                    SecureMessagingErrorReason::ResponseAuthentication,
                ),
            );
            assert_eq!(
                card.calls,
                index.checked_add(1).ok_or(TestErrorReason::Fixture)?
            );
        }
    }
    Ok(())
}
