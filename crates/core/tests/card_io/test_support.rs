// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::card_io::{
    CardCapabilities, CardChannel, CardConnection, CardControl, CardEvent, CardInterruption,
    CardProtocol, CardTransport, CardTransportErrorReason,
};
use serde::Deserialize;
use std::{cell::RefCell, rc::Rc};
use thiserror::Error;
#[derive(Debug, Error)]
pub enum TestError {
    #[error("fixture invalid")]
    Fixture,
    #[error("card operation failed")]
    Card(#[from] rmrtd_core::card_io::CardError),
    #[error("card input rejected")]
    Reason(#[from] rmrtd_core::card_io::CardErrorReason),
    #[error("PACE fixture failed")]
    PaceFixture(#[from] crate::pace_support::TestErrorReason),
    #[error("PACE protocol failed")]
    Pace(#[from] rmrtd_core::pace::PaceError),
    #[error("BAC fixture failed")]
    BacFixture(#[from] crate::bac_support::TestError),
    #[error("BAC protocol failed")]
    Bac(#[from] rmrtd_core::bac::BacErrorReason),
    #[error("CA input rejected")]
    CaReason(#[from] rmrtd_core::chip_authentication::CaErrorReason),
    #[error("CA exchange failed")]
    Ca(#[from] rmrtd_core::chip_authentication::CaError),
    #[error("TA input rejected")]
    TaReason(#[from] rmrtd_core::terminal_authentication::TaErrorReason),
    #[error("TA exchange failed")]
    Ta(#[from] rmrtd_core::terminal_authentication::TaError),
    #[error("CMS rejected")]
    Cms(#[from] rmrtd_core::errors::CmsErrorReason),
    #[error("APDU rejected")]
    Apdu(#[from] rmrtd_core::SecureMessagingErrorReason),
}
pub type TestResult = Result<(), TestError>;
pub fn hex(value: &str) -> Result<Vec<u8>, TestError> {
    hex::decode(value).map_err(|_| TestError::Fixture)
}
#[derive(Default)]
pub struct Control {
    pub checks: usize,
    pub fail_at: Option<usize>,
    pub events: Vec<CardEvent>,
}
impl CardControl for Control {
    fn check(&mut self) -> Result<(), CardInterruption> {
        self.checks = self.checks.checked_add(1).ok_or(CardInterruption::Clock)?;
        if self.fail_at == Some(self.checks) {
            Err(CardInterruption::Cancelled)
        } else {
            Ok(())
        }
    }
    fn observe(&mut self, event: CardEvent) {
        self.events.push(event);
    }
}
#[derive(Default)]
pub struct Record {
    pub commands: Vec<Vec<u8>>,
    pub closes: usize,
    pub opens: usize,
    pub wrong: bool,
}
pub struct Script {
    pub expected: Vec<Vec<u8>>,
    pub replies: Vec<Vec<u8>>,
    pub record: Rc<RefCell<Record>>,
    pub fail_at: Option<usize>,
    pub reported: Option<usize>,
    pub close_error: bool,
    pub open_error: bool,
}
impl Script {
    pub fn new(commands: &[String], responses: &[String]) -> Result<Self, TestError> {
        Ok(Self {
            expected: commands.iter().map(|s| hex(s)).collect::<Result<_, _>>()?,
            replies: responses.iter().map(|s| hex(s)).collect::<Result<_, _>>()?,
            record: Rc::new(RefCell::new(Record::default())),
            fail_at: None,
            reported: None,
            close_error: false,
            open_error: false,
        })
    }
    pub fn pairs(rows: &[(&str, &str)]) -> Result<Self, TestError> {
        Self::new(
            &rows.iter().map(|p| p.0.to_owned()).collect::<Vec<_>>(),
            &rows.iter().map(|p| p.1.to_owned()).collect::<Vec<_>>(),
        )
    }
}
// Captures are public synthetic test data. Physical handle/erasure contracts are
// exercised through the shared close counter, not a live NFC backend.
impl zeroize::ZeroizeOnDrop for Script {}
impl CardTransport for Script {
    fn open(&mut self, _control: &mut dyn CardControl) -> Result<(), CardTransportErrorReason> {
        self.record.borrow_mut().opens += 1;
        if self.open_error {
            Err(CardTransportErrorReason::Unavailable)
        } else {
            Ok(())
        }
    }
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
        _control: &mut dyn CardControl,
    ) -> Result<usize, CardTransportErrorReason> {
        let mut record = self.record.borrow_mut();
        let index = record.commands.len();
        record.commands.push(command.to_vec());
        if self.expected.get(index).map(Vec::as_slice) != Some(command) {
            record.wrong = true;
            return Err(CardTransportErrorReason::Delivery);
        }
        if self.fail_at == Some(index) {
            response.fill(0xa5);
            return Err(CardTransportErrorReason::Disconnected);
        }
        if let Some(size) = self.reported {
            return Ok(size);
        }
        let reply = self
            .replies
            .get(index)
            .ok_or(CardTransportErrorReason::Delivery)?;
        response
            .get_mut(..reply.len())
            .ok_or(CardTransportErrorReason::Delivery)?
            .copy_from_slice(reply);
        Ok(reply.len())
    }
    fn close(&mut self) -> Result<(), CardTransportErrorReason> {
        self.record.borrow_mut().closes += 1;
        if self.close_error {
            Err(CardTransportErrorReason::Delivery)
        } else {
            Ok(())
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    pub schema_version: u8,
    pub data_class: String,
    pub encodings: Vec<Encoding>,
    pub protected: Vec<Protected>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encoding {
    pub id: String,
    pub data: String,
    pub expected: Option<u32>,
    pub encoded: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protected {
    pub suite: u8,
    pub pace_id: String,
    pub commands: Vec<String>,
    pub responses: Vec<String>,
    pub plain_commands: Vec<String>,
    pub plain_responses: Vec<String>,
}
pub fn corpus() -> Result<Corpus, TestError> {
    let v: Corpus = serde_json::from_str(include_str!("../../../../vectors/card_io/cases.json"))
        .map_err(|_| TestError::Fixture)?;
    assert_eq!(v.schema_version, 1);
    assert_eq!(v.data_class, "public_synthetic_card_io");
    Ok(v)
}
pub type PaceConnection = (CardConnection<Script>, Control, Rc<RefCell<Record>>);
pub fn pace_connection(
    row: &Protected,
    tail_commands: &[String],
    tail_responses: &[String],
    caps: CardCapabilities,
) -> Result<PaceConnection, TestError> {
    let fixture = crate::pace_support::matrix()?
        .cases
        .into_iter()
        .find(|v| v.id == row.pace_id)
        .ok_or(TestError::Fixture)?;
    let mut commands = vec!["00a4000c".to_owned()];
    commands.extend(fixture.commands.iter().cloned());
    commands.extend_from_slice(tail_commands);
    let mut responses = vec!["9000".to_owned()];
    responses.extend(fixture.responses.iter().cloned());
    responses.extend_from_slice(tail_responses);
    let script = Script::new(&commands, &responses)?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut connection = CardConnection::open(script, caps, &mut control)?;
    connection.reset_to_master(&mut control)?;
    let mut lease = connection.begin_protocol(CardProtocol::Pace)?;
    assert!(lease.take_previous()?.is_none());
    let result = rmrtd_core::pace::establish_pace(
        &mut lease.transport(&mut control)?,
        &mut crate::pace_support::FixedRandom::new(&fixture)?,
        fixture.start()?,
        None,
    )?;
    Ok((
        lease.finish(CardChannel::from_pace(result))?,
        control,
        record,
    ))
}
