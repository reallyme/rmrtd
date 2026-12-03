// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::chip_authentication::{
    CaCommandMode, CaError, CaErrorReason, CaKey, CaPolicy, CaSelection, CaTransport,
    CaTransportErrorReason, CaWireMode,
};

use rmrtd_core::{
    SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession, SecureMessagingSuite,
};

use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};

use serde::Deserialize;

use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestErrorReason {
    #[error("public fixture invalid")]
    Fixture,
    #[error("CA failed")]
    Ca(#[from] CaErrorReason),
    #[error("CA protocol failed")]
    Protocol(#[from] CaError),
    #[error("secure messaging failed")]
    Messaging(#[from] rmrtd_core::SecureMessagingErrorReason),
    #[error("CMS failed")]
    Cms(#[from] rmrtd_core::errors::CmsErrorReason),
    #[error("primitive failed")]
    Primitive(#[from] rmrtd_crypto::primitives::PrimitiveErrorReason),
    #[error("group failed")]
    Group(#[from] rmrtd_crypto::prime_groups::GroupError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Corpus {
    pub(super) schema_version: u32,
    pub(super) data_class: String,
    pub(super) cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Case {
    pub(super) id: String,
    pub(super) domain: u32,
    pub(super) suite: u8,
    pub(super) key_id: u32,
    pub(super) oid: String,
    pub(super) spki: String,
    pub(super) dg14: String,
    pub(super) terminal_scalar: String,
    pub(super) terminal_public: String,
    pub(super) shared_secret: String,
    pub(super) encryption: String,
    pub(super) authentication: String,
    pub(super) compressed: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireCorpus {
    pub(super) schema_version: u32,
    pub(super) data_class: String,
    pub(super) cases: Vec<Wire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Wire {
    pub(super) case_id: String,
    pub(super) old_suite: u8,
    pub(super) mode: String,
    pub(super) wire: String,
    pub(super) old_encryption: String,
    pub(super) old_authentication: String,
    pub(super) commands: Vec<String>,
    pub(super) responses: Vec<String>,
    pub(super) confirmation: String,
    pub(super) confirmation_response: String,
    pub(super) denied_responses: Vec<String>,
    pub(super) invalid_structure_responses: Vec<String>,
    pub(super) old_key_confirmation: String,
    pub(super) wrong_confirmation: String,
    pub(super) short_confirmation: String,
    pub(super) confirmation_denied: String,
}

pub(super) fn cases() -> Result<Vec<Case>, TestErrorReason> {
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/chip_authentication/cases.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_ca_vectors");
    assert_eq!(corpus.cases.len(), 160);
    Ok(corpus.cases)
}

pub(super) fn wires() -> Result<Vec<Wire>, TestErrorReason> {
    let corpus: WireCorpus = serde_json::from_str(include_str!(
        "../../../../vectors/chip_authentication/protected.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_ca_wire");
    assert_eq!(corpus.cases.len(), 76);
    Ok(corpus.cases)
}

pub(super) fn bytes(raw: &str) -> Result<Vec<u8>, TestErrorReason> {
    hex::decode(raw).map_err(|_| TestErrorReason::Fixture)
}

pub(super) fn case(id: &str) -> Result<Case, TestErrorReason> {
    cases()?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or(TestErrorReason::Fixture)
}

pub(super) fn mode(wire: &Wire) -> CaCommandMode {
    if wire.mode == "kat" {
        CaCommandMode::Kat
    } else {
        CaCommandMode::At
    }
}

pub(super) fn wire_mode(wire: &Wire) -> CaWireMode {
    if wire.wire == "extended" {
        CaWireMode::Extended
    } else {
        CaWireMode::Chained
    }
}

pub(super) fn parse(row: &Case, mode: CaCommandMode) -> Result<CaKey, TestErrorReason> {
    Ok(CaKey::parse(
        &bytes(&row.dg14)?,
        CaSelection::new(
            &bytes(&row.oid)?,
            Some(row.key_id),
            mode,
            CaPolicy::AllowReducedStrength,
        )?,
    )?)
}

pub(super) struct Random {
    pub(super) value: Vec<u8>,
    pub(super) calls: usize,
    pub(super) fail: bool,
}

impl Random {
    pub(super) fn new(value: Vec<u8>) -> Self {
        Self {
            value,
            calls: 0,
            fail: false,
        }
    }
}

impl SecureRandom for Random {
    fn fill_secure(&mut self, out: &mut [u8], _purpose: RngOutputKind) -> Result<(), CryptoError> {
        self.calls += 1;
        if self.fail || out.len() != self.value.len() {
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        }
        out.copy_from_slice(&self.value);
        Ok(())
    }
}

pub(super) struct Transport {
    pub(super) commands: Vec<Vec<u8>>,
    pub(super) responses: Vec<Vec<u8>>,
    pub(super) calls: usize,
    pub(super) wrong: bool,
    pub(super) fail_at: Option<usize>,
    pub(super) size: Option<usize>,
}

impl Transport {
    pub(super) fn new(wire: &Wire, confirmation: bool) -> Result<Self, TestErrorReason> {
        let mut commands: Vec<_> = wire
            .commands
            .iter()
            .map(|x| bytes(x))
            .collect::<Result<_, _>>()?;
        let mut responses: Vec<_> = wire
            .responses
            .iter()
            .map(|x| bytes(x))
            .collect::<Result<_, _>>()?;
        if confirmation {
            commands.push(bytes(&wire.confirmation)?);
            responses.push(bytes(&wire.confirmation_response)?);
        }
        Ok(Self {
            commands,
            responses,
            calls: 0,
            wrong: false,
            fail_at: None,
            size: None,
        })
    }
}

impl CaTransport for Transport {
    fn transmit(
        &mut self,
        command: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CaTransportErrorReason> {
        let index = self.calls;
        self.calls += 1;
        if self
            .commands
            .get(index)
            .is_none_or(|expected| expected != command)
        {
            self.wrong = true;
            return Err(CaTransportErrorReason::Io);
        }
        if self.fail_at == Some(index) {
            return Err(CaTransportErrorReason::Disconnected);
        }
        if let Some(size) = self.size {
            return Ok(size);
        }
        let response = self
            .responses
            .get(index)
            .ok_or(CaTransportErrorReason::Io)?;
        let dest = out
            .get_mut(..response.len())
            .ok_or(CaTransportErrorReason::Io)?;
        dest.copy_from_slice(response);
        Ok(response.len())
    }
}

pub(super) fn old(wire: &Wire) -> Result<SecureMessagingSession, TestErrorReason> {
    let suite = wire.old_suite;
    let kind = match suite {
        0 => SecureMessagingSuite::TripleDes,
        1 => SecureMessagingSuite::Aes128,
        2 => SecureMessagingSuite::Aes192,
        _ => SecureMessagingSuite::Aes256,
    };
    Ok(SecureMessagingSession::new(SecureMessagingKeys::new(
        kind,
        &bytes(&wire.old_encryption)?,
        &bytes(&wire.old_authentication)?,
        &[0; 16][..if suite == 0 { 8 } else { 16 }],
        SecureMessagingPolicy::AllowTripleDes,
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignCorpus {
    pub(super) schema_version: u8,
    pub(super) data_class: String,
    pub(super) cases: Vec<SignEquivalence>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignEquivalence {
    pub(super) domain: u8,
    pub(super) scalar: String,
    pub(super) negative_scalar: String,
    pub(super) public: String,
    pub(super) negative_public: String,
    pub(super) compressed: String,
    pub(super) shared: String,
}

pub(super) fn sign_equivalences() -> Result<Vec<SignEquivalence>, TestErrorReason> {
    let corpus: SignCorpus = serde_json::from_str(include_str!(
        "../../../../vectors/chip_authentication/negated_ephemerals.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_ca_sign_equivalence");
    assert_eq!(corpus.cases.len(), 7);
    Ok(corpus.cases)
}
