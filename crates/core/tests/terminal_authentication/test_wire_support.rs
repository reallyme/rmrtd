// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{TestErrorReason, hex, pace_support};
use rmrtd_core::{
    BacKey, SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession,
    SecureMessagingSuite,
    chip_authentication::{
        CaCommandMode, CaKey, CaPolicy, CaSelection, CaTransport, CaTransportErrorReason,
        CaWireMode, ConfirmedCaSession,
    },
    terminal_authentication::{
        TaChipIdentifier, TaCryptoProvider, TaTransport, TaTransportErrorReason, TaWireMode,
    },
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
use serde::Deserialize;
use serde_json::Value;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireCorpus {
    pub schema_version: u32,
    pub data_class: String,
    pub identifiers: Vec<Identity>,
    pub cases: Vec<Wire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub id: String,
    kind: String,
    document_number: Option<String>,
    pace_case: Option<String>,
    pub identifier: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Wire {
    pub id: String,
    pub chain_case: String,
    pub ca_case: String,
    pub wire: String,
    pub provider: String,
    pub identity: String,
    pub challenge: String,
    pub message: String,
    pub signature: String,
    pub plain_commands: Vec<String>,
    pub commands: Vec<String>,
    pub responses: Vec<String>,
    pub denied: Vec<String>,
    pub extra_data: Vec<String>,
    pub short_challenge: String,
}
pub(super) fn corpus() -> Result<WireCorpus, TestErrorReason> {
    let corpus: WireCorpus = serde_json::from_str(include_str!(
        "../../../../vectors/terminal_authentication/protected.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_ta_wire");
    assert_eq!(corpus.identifiers.len(), 12);
    assert_eq!(corpus.cases.len(), 114);
    Ok(corpus)
}
pub(super) fn mode(raw: &str) -> Result<TaWireMode, TestErrorReason> {
    match raw {
        "short" => Ok(TaWireMode::Short),
        "extended" => Ok(TaWireMode::Extended),
        "chained" => Ok(TaWireMode::Chained),
        _ => Err(TestErrorReason::Fixture),
    }
}
pub(super) fn provider(raw: &str) -> Result<TaCryptoProvider, TestErrorReason> {
    match raw {
        "portable" => Ok(TaCryptoProvider::Portable),
        #[cfg(feature = "host-crypto")]
        "host" => Ok(TaCryptoProvider::Host),
        #[cfg(not(feature = "host-crypto"))]
        "host" => Err(TestErrorReason::Ta(
            rmrtd_core::terminal_authentication::TaErrorReason::Unsupported,
        )),
        _ => Err(TestErrorReason::Fixture),
    }
}
impl Identity {
    pub fn derive(&self) -> Result<TaChipIdentifier, TestErrorReason> {
        let value = match self.kind.as_str() {
            "bac" => TaChipIdentifier::from_bac_key(
                &BacKey::new(
                    self.document_number
                        .as_deref()
                        .ok_or(TestErrorReason::Fixture)?,
                    "740812",
                    "120415",
                )
                .map_err(|_| TestErrorReason::Fixture)?,
            )?,
            "pace" => {
                let name = self.pace_case.as_ref().ok_or(TestErrorReason::Fixture)?;
                let row = pace_support::matrix()?
                    .cases
                    .into_iter()
                    .find(|c| &c.id == name)
                    .ok_or(TestErrorReason::Fixture)?;
                TaChipIdentifier::from_pace(&pace_support::finish(&row)?)?
            }
            _ => return Err(TestErrorReason::Fixture),
        };
        assert_eq!(value.expose_identifier(), hex(&self.identifier)?);
        Ok(value)
    }
}
pub(super) struct Transport {
    pub commands: Vec<Vec<u8>>,
    pub responses: Vec<Vec<u8>>,
    pub calls: usize,
    pub wrong_command: bool,
    pub size: Option<usize>,
    pub fail_at: Option<usize>,
}
impl Transport {
    pub fn new(commands: &[String], responses: &[String]) -> Result<Self, TestErrorReason> {
        Ok(Self {
            commands: commands.iter().map(|s| hex(s)).collect::<Result<_, _>>()?,
            responses: responses.iter().map(|s| hex(s)).collect::<Result<_, _>>()?,
            calls: 0,
            wrong_command: false,
            size: None,
            fail_at: None,
        })
    }
    fn send(&mut self, command: &[u8], out: &mut [u8]) -> Result<usize, TaTransportErrorReason> {
        let index = self.calls;
        self.calls = self
            .calls
            .checked_add(1)
            .ok_or(TaTransportErrorReason::Delivery)?;
        if self
            .commands
            .get(index)
            .is_none_or(|expected| expected != command)
        {
            self.wrong_command = true;
            return Err(TaTransportErrorReason::Delivery);
        }
        if self.fail_at == Some(index) {
            return Err(TaTransportErrorReason::Unavailable);
        }
        if let Some(size) = self.size {
            return Ok(size);
        }
        let response = self
            .responses
            .get(index)
            .ok_or(TaTransportErrorReason::Delivery)?;
        out.get_mut(..response.len())
            .ok_or(TaTransportErrorReason::Delivery)?
            .copy_from_slice(response);
        Ok(response.len())
    }
}
impl TaTransport for Transport {
    fn transmit(
        &mut self,
        command: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TaTransportErrorReason> {
        self.send(command, out)
    }
}
impl CaTransport for Transport {
    fn transmit(
        &mut self,
        command: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CaTransportErrorReason> {
        self.send(command, out)
            .map_err(|_| CaTransportErrorReason::Io)
    }
}
struct Random(Vec<u8>);
impl SecureRandom for Random {
    fn fill_secure(&mut self, out: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        if out.len() != self.0.len() {
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        }
        out.copy_from_slice(&self.0);
        Ok(())
    }
}
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, TestErrorReason> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or(TestErrorReason::Fixture)
}
fn strings(value: &Value, name: &str) -> Result<Vec<String>, TestErrorReason> {
    value
        .get(name)
        .and_then(Value::as_array)
        .ok_or(TestErrorReason::Fixture)?
        .iter()
        .map(|s| {
            s.as_str()
                .map(str::to_owned)
                .ok_or(TestErrorReason::Fixture)
        })
        .collect()
}
struct CaFixture {
    key: CaKey,
    random: Random,
    old: SecureMessagingSession,
    transport: Transport,
}
fn ca_fixture(id: &str) -> Result<CaFixture, TestErrorReason> {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../../vectors/chip_authentication/cases.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    let row = cases
        .get("cases")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(id))
        })
        .ok_or(TestErrorReason::Fixture)?;
    let wires: Value = serde_json::from_str(include_str!(
        "../../../../vectors/chip_authentication/protected.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    let wire = wires
        .get("cases")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter().find(|w| {
                w.get("case_id").and_then(Value::as_str) == Some(id)
                    && w.get("old_suite").and_then(Value::as_u64) == Some(1)
                    && w.get("mode").and_then(Value::as_str) == Some("at")
                    && w.get("wire").and_then(Value::as_str) == Some("extended")
            })
        })
        .ok_or(TestErrorReason::Fixture)?;
    let key = CaKey::parse(
        &hex(field(row, "dg14")?)?,
        CaSelection::new(
            &hex(field(row, "oid")?)?,
            Some(7),
            CaCommandMode::At,
            CaPolicy::AllowReducedStrength,
        )?,
    )?;
    let random = Random(hex(field(row, "terminal_scalar")?)?);
    let old = SecureMessagingSession::new(SecureMessagingKeys::new(
        SecureMessagingSuite::Aes128,
        &hex(field(wire, "old_encryption")?)?,
        &hex(field(wire, "old_authentication")?)?,
        &[0; 16],
        SecureMessagingPolicy::AllowTripleDes,
    )?);
    let mut commands = strings(wire, "commands")?;
    commands.push(field(wire, "confirmation")?.to_owned());
    let mut responses = strings(wire, "responses")?;
    responses.push(field(wire, "confirmation_response")?.to_owned());
    let transport = Transport::new(&commands, &responses)?;
    Ok(CaFixture {
        key,
        random,
        old,
        transport,
    })
}
pub(super) fn confirmed_ca(id: &str) -> Result<ConfirmedCaSession, TestErrorReason> {
    let mut fixture = ca_fixture(id)?;
    let session = fixture
        .key
        .start(&mut fixture.random)?
        .establish(&mut fixture.transport, fixture.old, CaWireMode::Extended)?
        .confirm(&mut fixture.transport)?;
    assert_eq!(fixture.transport.calls, fixture.transport.commands.len());
    assert!(!fixture.transport.wrong_command);
    Ok(session)
}
#[cfg(feature = "host-crypto")]
pub(super) fn verified_ca() -> Result<rmrtd_core::chip_authentication::VerifiedCa, TestErrorReason>
{
    use rmrtd_core::{
        chip_authentication::{
            CaEphemeralRegistry, CaSessionBinding, CaStoreErrorReason, PendingCaChallenge,
        },
        sod::signed_data::{
            CmsPolicy, CmsRevocationPolicy, HostCmsCrypto, HostCmsTrust, RevocationUnavailable,
            SignedData,
        },
    };
    struct Registry(std::collections::BTreeSet<[u8; 32]>);
    impl CaEphemeralRegistry for Registry {
        fn reserve(&mut self, value: &[u8; 32]) -> Result<bool, CaStoreErrorReason> {
            Ok(self.0.insert(*value))
        }
    }
    let mut fixture = ca_fixture("d13_s1_named_ordinary")?;
    let root = include_bytes!("../../../../vectors/chip_authentication/csca.der");
    let anchors = [root.as_slice()];
    let signed = SignedData::parse_sod(include_bytes!(
        "../../../../vectors/chip_authentication/sod_d13.der"
    ))?;
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let content = signed.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        1783036800,
    )?;
    let key = fixture.key.authenticate(&content)?;
    let binding = CaSessionBinding::new(&[0x51; 32])?;
    let pending = PendingCaChallenge::issue(
        &key,
        &binding,
        1783036800,
        120,
        &mut fixture.random,
        &mut Registry(std::collections::BTreeSet::new()),
    )?;
    Ok(pending.verify(
        &key,
        &binding,
        &mut fixture.transport,
        fixture.old,
        CaWireMode::Extended,
        || 1783036801,
    )?)
}
