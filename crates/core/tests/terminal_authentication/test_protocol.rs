// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[cfg(feature = "host-crypto")]
#[path = "test_protocol_verified.rs"]
mod verified;
use super::wire_support::{self, Identity, Transport, Wire, confirmed_ca};
use super::{TestErrorReason, cases, decoded_chain, hex, today, validate};
use rmrtd_core::terminal_authentication::{
    CvcCertificateView, CvcDate, TaAlgorithm, TaChipIdentifier, TaClock, TaClockErrorReason,
    TaErrorReason as R, TaRequest, TaSigner, TaSignerErrorReason, TaSigningRequest, TaStage,
    TaWireMode,
};
struct Clock {
    values: Vec<CvcDate>,
    calls: usize,
    fail_at: Option<usize>,
}
impl Clock {
    fn fixed() -> Result<Self, TestErrorReason> {
        Ok(Self {
            values: vec![today()?; 3],
            calls: 0,
            fail_at: None,
        })
    }
}
impl TaClock for Clock {
    fn today(&mut self) -> Result<CvcDate, TaClockErrorReason> {
        let position = self.calls;
        self.calls = self
            .calls
            .checked_add(1)
            .ok_or(TaClockErrorReason::Unavailable)?;
        if self.fail_at == Some(position) {
            return Err(TaClockErrorReason::Unavailable);
        }
        self.values
            .get(position)
            .copied()
            .ok_or(TaClockErrorReason::Unavailable)
    }
}
struct Signer {
    message: Vec<u8>,
    signature: Vec<u8>,
    holder: Vec<u8>,
    algorithm: TaAlgorithm,
    calls: usize,
    wrong_request: bool,
    size: Option<usize>,
    fail: bool,
}
impl Signer {
    fn new(wire: &Wire) -> Result<Self, TestErrorReason> {
        let all = cases()?;
        let row = all
            .iter()
            .find(|c| c.id == wire.chain_case)
            .ok_or(TestErrorReason::Fixture)?;
        let raw = hex(row.chain.last().ok_or(TestErrorReason::Fixture)?)?;
        Ok(Self {
            message: hex(&wire.message)?,
            signature: hex(&wire.signature)?,
            holder: CvcCertificateView::parse(&raw)?.holder().encoded().to_vec(),
            algorithm: TaAlgorithm::from_oid_value(&hex(&row.algorithm)?)?,
            calls: 0,
            wrong_request: false,
            size: None,
            fail: false,
        })
    }
}
impl TaSigner for Signer {
    fn sign(
        &mut self,
        request: &TaSigningRequest<'_>,
        out: &mut [u8],
    ) -> Result<usize, TaSignerErrorReason> {
        self.calls = self
            .calls
            .checked_add(1)
            .ok_or(TaSignerErrorReason::Failed)?;
        if request.expose_message() != self.message
            || request.holder_reference() != self.holder
            || request.algorithm() != self.algorithm
        {
            self.wrong_request = true;
            return Err(TaSignerErrorReason::Denied);
        }
        if self.fail {
            return Err(TaSignerErrorReason::Unavailable);
        }
        if let Some(size) = self.size {
            return Ok(size);
        }
        out.get_mut(..self.signature.len())
            .ok_or(TaSignerErrorReason::Failed)?
            .copy_from_slice(&self.signature);
        Ok(self.signature.len())
    }
}
fn request<'a>(
    wire: &Wire,
    raw: &'a [Vec<u8>],
    identity: &Identity,
) -> Result<TaRequest<'a>, TestErrorReason> {
    let all = cases()?;
    let row = all
        .iter()
        .find(|c| c.id == wire.chain_case)
        .ok_or(TestErrorReason::Fixture)?;
    Ok(TaRequest::new(
        validate(row, raw, wire_support::provider(&wire.provider)?)?,
        identity.derive()?,
        wire_support::mode(&wire.wire)?,
    )?)
}
fn raw_chain(wire: &Wire) -> Result<Vec<Vec<u8>>, TestErrorReason> {
    let all = cases()?;
    decoded_chain(
        all.iter()
            .find(|c| c.id == wire.chain_case)
            .ok_or(TestErrorReason::Fixture)?,
    )
}
#[test]
fn independent_transcripts_bind_bac_pace_newest_ca_key_and_complete_authorization()
-> Result<(), TestErrorReason> {
    let corpus = wire_support::corpus()?;
    for wire in &corpus.cases {
        let raw = raw_chain(wire)?;
        let identity = corpus
            .identifiers
            .iter()
            .find(|i| i.id == wire.identity)
            .ok_or(TestErrorReason::Fixture)?;
        #[cfg(not(feature = "host-crypto"))]
        if wire.provider == "host" {
            assert!(matches!(
                request(wire, &raw, identity),
                Err(TestErrorReason::Ta(R::Unsupported))
            ));
            continue;
        }
        let request = request(wire, &raw, identity)?;
        let plan = request.planned_commands()?;
        let expected: Vec<Vec<u8>> = wire
            .plain_commands
            .iter()
            .take(plan.len())
            .map(|s| hex(s))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            plan.iter().map(|c| c.encoded()).collect::<Vec<_>>(),
            expected.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            "{}",
            wire.id
        );
        let mut transport = Transport::new(&wire.commands, &wire.responses)?;
        let mut signer = Signer::new(wire)?;
        let mut clock = Clock::fixed()?;
        let result = request.authenticate(
            confirmed_ca(&wire.ca_case)?,
            &mut transport,
            &mut signer,
            &mut clock,
        )?;
        assert_eq!(result.effective_rights().bits(), 3);
        assert!(result.issuer_binding().is_none());
        assert_eq!(result.expose_challenge(), hex(&wire.challenge)?);
        assert_eq!(result.transcript_binding().len(), 32);
        assert_eq!(result.holder_reference(), signer.holder);
        assert_eq!(result.authority_reference(), b"DEROOT00001");
        assert_eq!(transport.calls, wire.commands.len());
        assert!(!transport.wrong_command, "{}", wire.id);
        assert!(!signer.wrong_request);
        assert_eq!(signer.calls, 1);
        assert_eq!(clock.calls, 3);
    }
    Ok(())
}
#[test]
fn authenticated_denial_and_unexpected_data_stop_at_every_command_without_retry()
-> Result<(), TestErrorReason> {
    let corpus = wire_support::corpus()?;
    for wire in corpus
        .cases
        .iter()
        .filter(|w| w.chain_case == "ec_d12_s3" && w.identity == "bac_fillers")
    {
        let raw = raw_chain(wire)?;
        let identity = corpus
            .identifiers
            .iter()
            .find(|i| i.id == wire.identity)
            .ok_or(TestErrorReason::Fixture)?;
        for index in 0..wire.commands.len() {
            for extra in [false, true] {
                let mut transport = Transport::new(&wire.commands, &wire.responses)?;
                transport.responses[index] = hex(if extra {
                    &wire.extra_data[index]
                } else {
                    &wire.denied[index]
                })?;
                let mut signer = Signer::new(wire)?;
                let error = request(wire, &raw, identity)?
                    .authenticate(
                        confirmed_ca(&wire.ca_case)?,
                        &mut transport,
                        &mut signer,
                        &mut Clock::fixed()?,
                    )
                    .err()
                    .ok_or(TestErrorReason::Fixture)?;
                assert_eq!(
                    transport.calls,
                    index.checked_add(1).ok_or(TestErrorReason::Fixture)?
                );
                assert!(!transport.wrong_command);
                let expected = if !extra {
                    R::Denied(0x6982)
                } else {
                    R::SecureMessaging(
                        rmrtd_core::SecureMessagingErrorReason::ResponseAuthentication,
                    )
                };
                assert_eq!(error.reason, expected, "{} {index}", wire.id);
            }
        }
    }
    Ok(())
}

#[test]
fn signer_failures_and_wrong_output_never_send_external_authenticate() -> Result<(), TestErrorReason>
{
    let corpus = wire_support::corpus()?;
    let wire = corpus.cases.first().ok_or(TestErrorReason::Fixture)?;
    let raw = raw_chain(wire)?;
    let identity = corpus.identifiers.first().ok_or(TestErrorReason::Fixture)?;
    let challenge = wire
        .plain_commands
        .iter()
        .position(|s| s == "0084000008")
        .ok_or(TestErrorReason::Fixture)?;
    for count in [Some(0), Some(1), Some(385), Some(usize::MAX), None] {
        let mut transport = Transport::new(&wire.commands, &wire.responses)?;
        let mut signer = Signer::new(wire)?;
        signer.size = count;
        signer.signature[0] ^= 1;
        let error = request(wire, &raw, identity)?
            .authenticate(
                confirmed_ca(&wire.ca_case)?,
                &mut transport,
                &mut signer,
                &mut Clock::fixed()?,
            )
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(error.stage, TaStage::Sign);
        assert_eq!(
            error.reason,
            if count.is_some() {
                R::Length
            } else {
                R::Signature
            }
        );
        assert_eq!(signer.calls, 1);
        assert_eq!(
            transport.calls,
            challenge.checked_add(1).ok_or(TestErrorReason::Fixture)?
        );
    }
    let mut transport = Transport::new(&wire.commands, &wire.responses)?;
    let mut signer = Signer::new(wire)?;
    signer.fail = true;
    let error = request(wire, &raw, identity)?
        .authenticate(
            confirmed_ca(&wire.ca_case)?,
            &mut transport,
            &mut signer,
            &mut Clock::fixed()?,
        )
        .err()
        .ok_or(TestErrorReason::Fixture)?;
    assert_eq!(error.reason, R::Signer(TaSignerErrorReason::Unavailable));
    assert_eq!(signer.calls, 1);
    Ok(())
}
#[test]
fn expiry_and_clock_rollback_fail_before_signing_transmission_or_result()
-> Result<(), TestErrorReason> {
    let corpus = wire_support::corpus()?;
    let wire = corpus.cases.first().ok_or(TestErrorReason::Fixture)?;
    let raw = raw_chain(wire)?;
    let identity = corpus.identifiers.first().ok_or(TestErrorReason::Fixture)?;
    for (dates, stage) in [
        (vec![CvcDate::from_ymd(2031, 1, 1)?], TaStage::Prepare),
        (
            vec![today()?, CvcDate::from_ymd(2028, 1, 1)?],
            TaStage::Sign,
        ),
        (
            vec![today()?, CvcDate::from_ymd(2025, 1, 1)?],
            TaStage::Sign,
        ),
        (
            vec![today()?, today()?, CvcDate::from_ymd(2028, 1, 1)?],
            TaStage::Authenticate,
        ),
        (
            vec![today()?, CvcDate::from_ymd(2026, 1, 2)?, today()?],
            TaStage::Authenticate,
        ),
    ] {
        let mut clock = Clock {
            values: dates,
            calls: 0,
            fail_at: None,
        };
        let mut transport = Transport::new(&wire.commands, &wire.responses)?;
        let mut signer = Signer::new(wire)?;
        let error = request(wire, &raw, identity)?
            .authenticate(
                confirmed_ca(&wire.ca_case)?,
                &mut transport,
                &mut signer,
                &mut clock,
            )
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(error.reason, R::Validity);
        assert_eq!(error.stage, stage);
        if stage == TaStage::Prepare {
            assert_eq!(transport.calls, 0);
            assert_eq!(signer.calls, 0);
        } else if stage == TaStage::Sign {
            assert!(transport.calls < wire.commands.len());
        } else {
            assert_eq!(transport.calls, wire.commands.len());
        }
    }
    for position in 0..3 {
        let mut clock = Clock::fixed()?;
        clock.fail_at = Some(position);
        let mut transport = Transport::new(&wire.commands, &wire.responses)?;
        let mut signer = Signer::new(wire)?;
        let error = request(wire, &raw, identity)?
            .authenticate(
                confirmed_ca(&wire.ca_case)?,
                &mut transport,
                &mut signer,
                &mut clock,
            )
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(error.reason, R::Clock(TaClockErrorReason::Unavailable));
    }
    Ok(())
}
#[test]
fn ambiguous_transport_delivery_never_retries_any_stage() -> Result<(), TestErrorReason> {
    let corpus = wire_support::corpus()?;
    let wire = corpus.cases.first().ok_or(TestErrorReason::Fixture)?;
    let raw = raw_chain(wire)?;
    let identity = corpus.identifiers.first().ok_or(TestErrorReason::Fixture)?;
    for index in 0..wire.commands.len() {
        let mut transport = Transport::new(&wire.commands, &wire.responses)?;
        transport.fail_at = Some(index);
        let mut signer = Signer::new(wire)?;
        let error = request(wire, &raw, identity)?
            .authenticate(
                confirmed_ca(&wire.ca_case)?,
                &mut transport,
                &mut signer,
                &mut Clock::fixed()?,
            )
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(
            error.reason,
            R::Transport(rmrtd_core::terminal_authentication::TaTransportErrorReason::Unavailable)
        );
        assert_eq!(
            transport.calls,
            index.checked_add(1).ok_or(TestErrorReason::Fixture)?
        );
        assert!(!transport.wrong_command);
    }
    Ok(())
}
#[test]
fn short_transport_mismatch_is_rejected_during_preflight() -> Result<(), TestErrorReason> {
    let all = cases()?;
    for name in ["ec_d17_s5", "rsa_2048_s4", "rsa_3072_s6"] {
        let case = all
            .iter()
            .find(|c| c.id == name)
            .ok_or(TestErrorReason::Fixture)?;
        let raw = decoded_chain(case)?;
        let chain = validate(
            case,
            &raw,
            rmrtd_core::terminal_authentication::TaCryptoProvider::Portable,
        )?;
        let identifier = TaChipIdentifier::from_bac_key(
            &rmrtd_core::BacKey::new("L898902C<", "740812", "120415")
                .map_err(|_| TestErrorReason::Fixture)?,
        )?;
        assert_eq!(
            TaRequest::new(chain, identifier, TaWireMode::Short).err(),
            Some(R::Size)
        );
    }
    Ok(())
}
#[test]
fn malformed_challenges_transport_counts_and_response_authentication_cannot_reach_signer()
-> Result<(), TestErrorReason> {
    let corpus = wire_support::corpus()?;
    let wire = corpus.cases.first().ok_or(TestErrorReason::Fixture)?;
    let raw = raw_chain(wire)?;
    let identity = corpus.identifiers.first().ok_or(TestErrorReason::Fixture)?;
    let challenge = wire
        .plain_commands
        .iter()
        .position(|s| s == "0084000008")
        .ok_or(TestErrorReason::Fixture)?;
    let mut transport = Transport::new(&wire.commands, &wire.responses)?;
    transport.responses[challenge] = hex(&wire.short_challenge)?;
    let mut signer = Signer::new(wire)?;
    let error = request(wire, &raw, identity)?
        .authenticate(
            confirmed_ca(&wire.ca_case)?,
            &mut transport,
            &mut signer,
            &mut Clock::fixed()?,
        )
        .err()
        .ok_or(TestErrorReason::Fixture)?;
    assert_eq!(error.stage, TaStage::Challenge);
    assert_eq!(error.reason, R::Length);
    assert_eq!(signer.calls, 0);
    for size in [0, 1, 513, usize::MAX] {
        let mut transport = Transport::new(&wire.commands, &wire.responses)?;
        transport.size = Some(size);
        let mut signer = Signer::new(wire)?;
        let error = request(wire, &raw, identity)?
            .authenticate(
                confirmed_ca(&wire.ca_case)?,
                &mut transport,
                &mut signer,
                &mut Clock::fixed()?,
            )
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(error.reason, R::Length);
        assert_eq!(transport.calls, 1);
        assert_eq!(signer.calls, 0);
    }
    let mut transport = Transport::new(&wire.commands, &wire.responses)?;
    let last = transport.responses[0]
        .len()
        .checked_sub(3)
        .ok_or(TestErrorReason::Fixture)?;
    transport.responses[0][last] ^= 1;
    let mut signer = Signer::new(wire)?;
    let error = request(wire, &raw, identity)?
        .authenticate(
            confirmed_ca(&wire.ca_case)?,
            &mut transport,
            &mut signer,
            &mut Clock::fixed()?,
        )
        .err()
        .ok_or(TestErrorReason::Fixture)?;
    assert!(matches!(error.reason, R::SecureMessaging(_)));
    assert_eq!(transport.calls, 1);
    assert_eq!(signer.calls, 0);
    Ok(())
}
