// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{TestError, TestResult, corpus, hex, pace_connection};
use rmrtd_core::{
    BacKey,
    card_io::{
        CardCapabilities, CardChannel, CardChannelKind, CardFile, CardProtocol, FileAddressing,
    },
    chip_authentication::{CaCommandMode, CaKey, CaPolicy, CaSelection, CaWireMode},
    terminal_authentication::{
        CvcDate, CvcTrustAnchor, TaChipIdentifier, TaClock, TaClockErrorReason, TaCryptoProvider,
        TaPolicy, TaRequest, TaSigner, TaSignerErrorReason, TaSigningRequest, TaWireMode,
        ValidatedTaChain,
    },
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema_version: u8,
    data_class: String,
    pace_id: String,
    commands: Vec<String>,
    responses: Vec<String>,
    ta_message: String,
    ta_signature: String,
}
struct Random;
impl SecureRandom for Random {
    fn fill_secure(&mut self, out: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        out.fill(0);
        *out.last_mut()
            .ok_or(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)? = 2;
        Ok(())
    }
}
struct Clock;
impl TaClock for Clock {
    fn today(&mut self) -> Result<CvcDate, TaClockErrorReason> {
        CvcDate::from_ymd(2026, 7, 3).map_err(|_| TaClockErrorReason::Unavailable)
    }
}
struct Signer {
    message: Vec<u8>,
    signature: Vec<u8>,
}
impl TaSigner for Signer {
    fn sign(
        &mut self,
        request: &TaSigningRequest<'_>,
        out: &mut [u8],
    ) -> Result<usize, TaSignerErrorReason> {
        if request.expose_message() != self.message {
            return Err(TaSignerErrorReason::Denied);
        }
        out.get_mut(..self.signature.len())
            .ok_or(TaSignerErrorReason::Failed)?
            .copy_from_slice(&self.signature);
        Ok(self.signature.len())
    }
}
fn selection() -> Result<CaSelection, TestError> {
    Ok(CaSelection::new(
        &[4, 0, 127, 0, 7, 2, 2, 3, 2, 2],
        Some(7),
        CaCommandMode::At,
        CaPolicy::ModernOnly,
    )?)
}
#[cfg(feature = "host-crypto")]
fn authenticated() -> Result<rmrtd_core::chip_authentication::AuthenticatedCaKey, TestError> {
    use rmrtd_core::sod::signed_data::{
        CmsPolicy, CmsRevocationPolicy, HostCmsCrypto, HostCmsTrust, RevocationUnavailable,
        SignedData,
    };
    let anchors = [include_bytes!("../../../../vectors/chip_authentication/csca.der").as_slice()];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let sod = SignedData::parse_sod(include_bytes!(
        "../../../../vectors/chip_authentication/sod_d13.der"
    ))?;
    let content = sod.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        1783036800,
    )?;
    Ok(CaKey::parse(
        include_bytes!("../../../../vectors/chip_authentication/dg14_ec.der"),
        selection()?,
    )?
    .authenticate(&content)?)
}
#[cfg(feature = "host-crypto")]
struct Registry(bool);
#[cfg(feature = "host-crypto")]
impl rmrtd_core::chip_authentication::CaEphemeralRegistry for Registry {
    fn reserve(
        &mut self,
        _value: &[u8; 32],
    ) -> Result<bool, rmrtd_core::chip_authentication::CaStoreErrorReason> {
        let fresh = !self.0;
        self.0 = true;
        Ok(fresh)
    }
}
fn run(server: bool) -> TestResult {
    let wire: Handoff =
        serde_json::from_str(include_str!("../../../../vectors/card_io/handoff.json"))
            .map_err(|_| TestError::Fixture)?;
    assert_eq!(wire.schema_version, 1);
    assert_eq!(wire.data_class, "public_synthetic_card_handoff");
    let base = corpus()?
        .protected
        .into_iter()
        .find(|r| r.pace_id == wire.pace_id)
        .ok_or(TestError::Fixture)?;
    let caps = CardCapabilities::new(65544, 65538, true, true, 220, 64)?;
    let (mut c, mut control, record) =
        pace_connection(&base, &wire.commands, &wire.responses, caps)?;
    c.select_emrtd(&mut control)?;
    let mut lease = c.begin_protocol(CardProtocol::ChipAuthentication)?;
    let old = lease
        .take_previous()?
        .ok_or(TestError::Fixture)?
        .into_secure_messaging();
    let channel = if server {
        #[cfg(feature = "host-crypto")]
        {
            use rmrtd_core::chip_authentication::{CaSessionBinding, PendingCaChallenge};
            let key = authenticated()?;
            let binding = CaSessionBinding::new(&[0x51; 32])?;
            let mut registry = Registry(false);
            let pending = PendingCaChallenge::issue(
                &key,
                &binding,
                1783036800,
                300,
                &mut Random,
                &mut registry,
            )?;
            assert!(registry.0);
            let verified = pending.verify(
                &key,
                &binding,
                &mut lease.transport(&mut control)?,
                old,
                CaWireMode::Extended,
                || 1783036800,
            )?;
            CardChannel::from_verified_chip(verified)
        }
        #[cfg(not(feature = "host-crypto"))]
        {
            return Err(TestError::Fixture);
        }
    } else {
        let key = CaKey::parse(
            include_bytes!("../../../../vectors/chip_authentication/dg14_ec.der"),
            selection()?,
        )?;
        let agreement = key.start(&mut Random)?;
        let mut transport = lease.transport(&mut control)?;
        CardChannel::from_confirmed_chip(
            agreement
                .establish(&mut transport, old, CaWireMode::Extended)?
                .confirm(&mut transport)?,
        )
    };
    let c = lease.finish(channel)?;
    assert_eq!(
        c.channel_owner()?.ok_or(TestError::Fixture)?.kind(),
        if server {
            CardChannelKind::VerifiedChip
        } else {
            CardChannelKind::ConfirmedChip
        }
    );
    let expected = c.channel_owner()?.and_then(|o| o.verified_chip()).map(|v| {
        (
            v.document_binding().to_vec(),
            v.session_binding().to_vec(),
            v.challenge_fingerprint().to_vec(),
            v.verified_at(),
        )
    });
    let anchor = CvcTrustAnchor::from_trusted_certificate(
        include_bytes!("../../../../vectors/terminal_authentication/cvc_ec_root.der"),
        TaPolicy::ModernEac,
        TaCryptoProvider::Portable,
    )?;
    let chain = ValidatedTaChain::validate(
        &anchor,
        &[
            include_bytes!("../../../../vectors/terminal_authentication/cvc_ec_dv.der"),
            include_bytes!("../../../../vectors/terminal_authentication/cvc_ec_is.der"),
        ],
        CvcDate::from_ymd(2026, 7, 3)?,
        TaPolicy::ModernEac,
        TaCryptoProvider::Portable,
    )?;
    let identifier = TaChipIdentifier::from_bac_key(
        &BacKey::new("L898902C<", "740812", "120415").map_err(|_| TestError::Fixture)?,
    )?;
    let request = TaRequest::new(chain, identifier, TaWireMode::Extended)?;
    let mut lease = c.begin_protocol(CardProtocol::TerminalAuthentication)?;
    let old = lease.take_previous()?.ok_or(TestError::Fixture)?;
    let mut signer = Signer {
        message: hex(&wire.ta_message)?,
        signature: hex(&wire.ta_signature)?,
    };
    let result = if server {
        request.authenticate_verified(
            old.into_verified_chip()?,
            &mut lease.transport(&mut control)?,
            &mut signer,
            &mut Clock,
        )?
    } else {
        request.authenticate(
            old.into_confirmed_chip()?,
            &mut lease.transport(&mut control)?,
            &mut signer,
            &mut Clock,
        )?
    };
    let mut c = lease.finish(CardChannel::from_terminal(result))?;
    assert_eq!(
        c.open_file(
            CardFile::data_group(rmrtd_core::DataGroupId::Dg14)?,
            4096,
            FileAddressing::FileIdentifier,
            &mut control
        )?,
        include_bytes!("../../../../vectors/chip_authentication/dg14_ec.der").len()
    );
    let mut out = [0; 4];
    assert_eq!(c.read_file(0, &mut out, &mut control)?, 4);
    assert_eq!(
        &out,
        include_bytes!("../../../../vectors/chip_authentication/dg14_ec.der")
            .get(..4)
            .ok_or(TestError::Fixture)?
    );
    let terminal = c
        .channel_owner()?
        .and_then(|o| o.terminal())
        .ok_or(TestError::Fixture)?;
    if let Some((document, session, fingerprint, time)) = expected {
        let binding = terminal.issuer_binding().ok_or(TestError::Fixture)?;
        assert_eq!(binding.document_binding(), document);
        assert_eq!(binding.session_binding(), session);
        assert_eq!(binding.challenge_fingerprint(), fingerprint);
        assert_eq!(binding.ca_verified_at(), time);
    } else {
        assert!(terminal.issuer_binding().is_none());
    }
    assert!(!record.borrow().wrong);
    assert_eq!(
        record.borrow().commands.len(),
        wire.commands
            .len()
            .checked_add(6)
            .ok_or(TestError::Fixture)?
    );
    c.close(&mut control)?;
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}
#[test]
fn confirmed_ca_and_ta_owners_survive_file_reads_on_the_same_activation() -> TestResult {
    run(false)
}
#[cfg(feature = "host-crypto")]
#[test]
fn server_verified_ca_and_ta_context_survive_transport_handoffs_and_file_io() -> TestResult {
    run(true)
}
