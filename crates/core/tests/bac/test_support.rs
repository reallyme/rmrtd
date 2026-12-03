// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::bac::{
    BacErrorReason, BacKey, BacKeyError, BacPending, BacPolicy, BacStaticKeys, BacTransport,
    BacTransportErrorReason,
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
use thiserror::Error;

pub const CARD: &str = "4608f91988702212";
pub const RANDOM: &str = "781723860c06c2260b795240cb7049b01c19b33e32804f0b";
pub const REQUEST: &str =
    "72c29c2371cc9bdb65b779b8e8d37b29ecc154aa56a8799fae2f498f76ed92f25f1448eea8ad90a7";
pub const RESPONSE: &str =
    "46b9342a41396cd7386bf5803104d7cedc122b9132139baf2eedc94ee178534f2f2d235d074d7449";
#[derive(Debug, Error)]
pub enum TestError {
    #[error("hex fixture invalid")]
    Hex(#[from] hex::FromHexError),
    #[error("BAC key rejected")]
    Key(#[from] BacKeyError),
    #[error("BAC rejected")]
    Bac(#[from] BacErrorReason),
}
pub type TestResult = Result<(), TestError>;
pub fn bytes(hex: &str) -> Result<Vec<u8>, TestError> {
    Ok(hex::decode(hex)?)
}
pub fn key() -> Result<BacKey, TestError> {
    Ok(BacKey::new("L898902C<", "690806", "940623")?)
}
pub fn keys() -> Result<BacStaticKeys, TestError> {
    Ok(BacStaticKeys::from_key(&key()?)?)
}
pub struct FixedRandom {
    pub bytes: Vec<u8>,
    pub calls: usize,
    pub fail_at: Option<usize>,
    position: usize,
}
impl FixedRandom {
    pub fn new() -> Result<Self, TestError> {
        Ok(Self {
            bytes: bytes(RANDOM)?,
            calls: 0,
            fail_at: None,
            position: 0,
        })
    }
}
impl SecureRandom for FixedRandom {
    fn fill_secure(&mut self, out: &mut [u8], kind: RngOutputKind) -> Result<(), CryptoError> {
        self.calls += 1;
        assert_eq!(kind, RngOutputKind::Generic);
        if self.fail_at == Some(self.calls) {
            out.fill(0xA5);
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        }
        let end = self.position + out.len();
        out.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}
pub fn pending() -> Result<BacPending, TestError> {
    Ok(BacPending::start(
        keys()?,
        BacPolicy::Enabled,
        &bytes(CARD)?,
        &mut FixedRandom::new()?,
    )?)
}
pub struct ScriptedCard {
    pub replies: Vec<Vec<u8>>,
    pub commands: Vec<Vec<u8>>,
    pub failure: Option<BacTransportErrorReason>,
    pub failure_at: Option<usize>,
    pub reported: Option<usize>,
}
impl ScriptedCard {
    pub fn new() -> Result<Self, TestError> {
        let mut challenge = bytes(CARD)?;
        challenge.extend_from_slice(&[0x90, 0]);
        let mut auth = bytes(RESPONSE)?;
        auth.extend_from_slice(&[0x90, 0]);
        Ok(Self {
            replies: vec![challenge, auth],
            commands: vec![],
            failure: None,
            failure_at: None,
            reported: None,
        })
    }
}
impl BacTransport for ScriptedCard {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, BacTransportErrorReason> {
        self.commands.push(command.to_vec());
        if let Some(reason) = self
            .failure
            .filter(|_| self.failure_at.is_none_or(|n| n == self.commands.len()))
        {
            response.fill(0xA5);
            return Err(reason);
        }
        if let Some(size) = self.reported {
            return Ok(size);
        }
        let reply = self.replies.remove(0);
        if reply.len() > response.len() {
            return Ok(reply.len());
        }
        response[..reply.len()].copy_from_slice(&reply);
        Ok(reply.len())
    }
}
