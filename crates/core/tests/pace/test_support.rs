// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::pace::{
    PaceError, PaceErrorReason, PaceKeyReference, PaceKeySpec, PaceKeySpecError,
    PaceParameterReference, PacePasswordPolicy, PacePolicy, PaceSecretKeyAlgorithm,
    PaceSecretKeySpec, PaceSession, PaceStart, PaceStaticKey, PaceSuite,
};
use rmrtd_core::security::infos::StandardDomain;
use rmrtd_core::{SecureMessagingErrorReason, errors::CmsErrorReason};
use rmrtd_crypto::{
    primitives::PrimitiveErrorReason,
    random::{CryptoError, RngOutputKind, SecureRandom},
};
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TestErrorReason {
    #[error("invalid public test fixture")]
    Fixture,
    #[error("PACE key failed")]
    Key(#[from] PaceKeySpecError),
    #[error("PACE failed")]
    Pace(#[from] PaceError),
    #[error("PACE operation failed")]
    Reason(#[from] PaceErrorReason),
    #[error("secure messaging failed")]
    Messaging(#[from] SecureMessagingErrorReason),
    #[error("primitive failed")]
    Primitive(#[from] PrimitiveErrorReason),
    #[error("CMS failed")]
    Cms(#[from] CmsErrorReason),
    #[cfg(feature = "host-crypto")]
    #[error("CardSecurity failed")]
    CardSecurity(#[from] rmrtd_core::security::card_security::CardSecurityError),
}
pub type TestResult = Result<(), TestErrorReason>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    pub schema_version: u8,
    pub data_class: String,
    pub source: String,
    pub source_sha256: String,
    pub apdu_construction: String,
    pub cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub source_section: String,
    pub domain: u32,
    pub oid: String,
    pub password_kind: String,
    pub password_fields: Vec<String>,
    pub static_key: String,
    pub entropy: Vec<String>,
    pub published_agreement_scalar: Option<String>,
    pub commands: Vec<String>,
    pub responses: Vec<String>,
    pub encryption_key: String,
    pub authentication_key: String,
    pub static_chip_key_info: Option<String>,
}
pub fn bytes(value: &str) -> Result<Vec<u8>, TestErrorReason> {
    hex::decode(value).map_err(|_| TestErrorReason::Fixture)
}
pub fn corpus() -> Result<Corpus, TestErrorReason> {
    serde_json::from_str(include_str!(
        "../../../../vectors/pace/icao_worked_examples.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)
}
pub fn matrix() -> Result<Corpus, TestErrorReason> {
    serde_json::from_str(include_str!(
        "../../../../vectors/pace/synthetic_transcripts.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)
}
pub fn case(id: &str) -> Result<Case, TestErrorReason> {
    corpus()?
        .cases
        .into_iter()
        .find(|row| row.id == id)
        .ok_or(TestErrorReason::Fixture)
}
impl Case {
    pub fn suite(&self) -> Result<PaceSuite, TestErrorReason> {
        let domain = StandardDomain::from_id(self.domain).map_err(|_| TestErrorReason::Fixture)?;
        Ok(PaceSuite::new(
            &bytes(&self.oid)?,
            domain,
            PacePolicy::AllowReducedStrength,
        )?)
    }
    pub fn start(&self) -> Result<PaceStart, TestErrorReason> {
        let suite = self.suite()?;
        let key = match self.password_kind.as_str() {
            "mrz" => {
                let [number, birth, expiry] = self.password_fields.as_slice() else {
                    return Err(TestErrorReason::Fixture);
                };
                let password = PaceKeySpec::create_mrz_key(number, birth, expiry)?;
                PaceStaticKey::derive(suite, &password, PacePasswordPolicy::MrzOrCan)?
            }
            "can" => {
                let [can] = self.password_fields.as_slice() else {
                    return Err(TestErrorReason::Fixture);
                };
                PaceStaticKey::derive(
                    suite,
                    &PaceKeySpec::create_can_key(can)?,
                    PacePasswordPolicy::MrzOrCan,
                )?
            }
            "derived" => PaceStaticKey::from_derived(
                suite,
                PaceSecretKeySpec::new(
                    &bytes(&self.static_key)?,
                    PaceSecretKeyAlgorithm::Aes,
                    PaceKeyReference::Mrz,
                )?,
                PacePasswordPolicy::MrzOrCan,
            )?,
            _ => return Err(TestErrorReason::Fixture),
        };
        assert_eq!(key.expose_secret(), bytes(&self.static_key)?);
        Ok(PaceStart::new(key, PaceParameterReference::Omit))
    }
    pub fn command(&self, index: usize) -> Result<Vec<u8>, TestErrorReason> {
        bytes(self.commands.get(index).ok_or(TestErrorReason::Fixture)?)
    }
    pub fn response(&self, index: usize) -> Result<Vec<u8>, TestErrorReason> {
        bytes(self.responses.get(index).ok_or(TestErrorReason::Fixture)?)
    }
}
pub struct FixedRandom {
    values: Vec<Vec<u8>>,
    pub calls: usize,
    pub fail_at: Option<usize>,
}
impl FixedRandom {
    pub fn new(row: &Case) -> Result<Self, TestErrorReason> {
        Ok(Self {
            values: row
                .entropy
                .iter()
                .map(|value| bytes(value))
                .collect::<Result<_, _>>()?,
            calls: 0,
            fail_at: None,
        })
    }
}
impl SecureRandom for FixedRandom {
    fn fill_secure(&mut self, output: &mut [u8], kind: RngOutputKind) -> Result<(), CryptoError> {
        assert_eq!(kind, RngOutputKind::Generic);
        let error = CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE;
        let position = self.calls;
        self.calls = self.calls.checked_add(1).ok_or(error)?;
        output.fill(0xa5);
        if self.fail_at == Some(self.calls) {
            return Err(error);
        }
        let Some(value) = self
            .values
            .get(position)
            .filter(|value| value.len() == output.len())
        else {
            return Err(error);
        };
        output.copy_from_slice(value);
        Ok(())
    }
}
pub fn finish(row: &Case) -> Result<PaceSession, TestErrorReason> {
    let mut rng = FixedRandom::new(row)?;
    let select = row.start()?;
    assert_eq!(select.command()?.encoded(), row.command(0)?);
    let nonce = select.accept(&row.response(0)?)?;
    assert_eq!(nonce.command()?.encoded(), row.command(1)?);
    let mapping = nonce.accept(&row.response(1)?, &mut rng)?;
    assert_eq!(mapping.command()?.encoded(), row.command(2)?);
    let agreement = mapping.accept(&row.response(2)?, &mut rng)?;
    assert_eq!(agreement.command()?.encoded(), row.command(3)?);
    let authentication = agreement.accept(&row.response(3)?)?;
    assert_eq!(authentication.command()?.encoded(), row.command(4)?);
    let result = authentication.finish(&row.response(4)?)?;
    assert_eq!(rng.calls, 2);
    Ok(result)
}
pub fn nonce(row: &Case) -> Result<rmrtd_core::pace::PaceNonce, TestErrorReason> {
    Ok(row.start()?.accept(&row.response(0)?)?)
}
pub fn mapping(
    row: &Case,
) -> Result<(rmrtd_core::pace::PaceMapping, FixedRandom), TestErrorReason> {
    let mut rng = FixedRandom::new(row)?;
    let mapping = nonce(row)?.accept(&row.response(1)?, &mut rng)?;
    Ok((mapping, rng))
}
pub fn agreement(row: &Case) -> Result<rmrtd_core::pace::PaceAgreement, TestErrorReason> {
    let (mapping, mut rng) = mapping(row)?;
    Ok(mapping.accept(&row.response(2)?, &mut rng)?)
}
pub fn authentication(row: &Case) -> Result<rmrtd_core::pace::PaceAuthentication, TestErrorReason> {
    Ok(agreement(row)?.accept(&row.response(3)?)?)
}
pub fn frame(tag: u32, value: &[u8]) -> Result<Vec<u8>, TestErrorReason> {
    rmrtd_core::dg::encoding::encode_lds_envelope(tag, value)
        .map(|bytes| bytes.to_vec())
        .map_err(|_| TestErrorReason::Fixture)
}
pub fn response(tag: u32, value: &[u8]) -> Result<Vec<u8>, TestErrorReason> {
    let mut result = frame(0x7c, &frame(tag, value)?)?;
    result.extend_from_slice(&[0x90, 0]);
    Ok(result)
}
pub fn command_value(raw: &[u8]) -> Result<Vec<u8>, TestErrorReason> {
    use rmrtd_core::parsing::ber_tlv::parse_tlv_exact;
    let command = rmrtd_core::CommandApduView::parse(raw)?;
    let outer = parse_tlv_exact(command.data()).map_err(|_| TestErrorReason::Fixture)?;
    Ok(parse_tlv_exact(outer.value)
        .map_err(|_| TestErrorReason::Fixture)?
        .value
        .to_vec())
}
pub fn rejected<T>(
    result: Result<T, PaceError>,
    stage: rmrtd_core::pace::PaceStage,
    expected: PaceErrorReason,
) {
    let error = result.err();
    assert_eq!(error.map(PaceError::stage), Some(stage));
    assert_eq!(error.map(PaceError::reason), Some(expected));
}
