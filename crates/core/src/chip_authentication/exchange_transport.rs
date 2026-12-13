// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CaAgreement, CaError, CaErrorReason as R, CaStage, CaSuite, CaTransportErrorReason, CaWireMode,
    MAX_CA_RESPONSE_BYTES, wire,
};
use crate::security::secure_messaging::{SecureMessagingKeys, SecureMessagingSession};
use rmrtd_crypto::primitives::SecretBytes;
use zeroize::Zeroizing;
/// Adapter borrows are transient: never retain/log buffers or export server keys.
/// Cancellation and ambiguous delivery are terminal failures for this attempt.
pub trait CaTransport {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, CaTransportErrorReason>;
}
/// Agreement completed and new keys installed. No new-key response has yet
/// authenticated the chip, and no issuer or server freshness claim is made.
pub struct CaSession {
    channel: SecureMessagingSession,
    key_id: zeroize::Zeroizing<Option<u32>>,
    suite: CaSuite,
    compressed: SecretBytes,
}
impl CaAgreement {
    /// Consumes the prior protected channel. The final CA response must verify
    /// with its old keys/SSC before restart (ICAO 9303-11 9.8.2).
    pub fn establish(
        self,
        transport: &mut impl CaTransport,
        mut previous: SecureMessagingSession,
        wire: CaWireMode,
    ) -> Result<CaSession, CaError> {
        let result = (|| {
            let commands = self
                .commands(wire)
                .map_err(|r| CaStage::Prepare.failure(r))?;
            for command in &commands {
                let response = exchange(transport, &mut previous, command.encoded())
                    .map_err(|r| command.stage.failure(r))?;
                wire::validate_response(command, response.data(), response.status_word())
                    .map_err(|r| command.stage.failure(r))?;
            }
            let (suite, policy) = self.suite.sm();
            let width = if self.suite.cipher() == crate::security::infos::SymmetricSuite::Tdes {
                8
            } else {
                16
            };
            let keys = SecureMessagingKeys::new(
                suite,
                self.encryption.expose_secret(),
                self.authentication.expose_secret(),
                &[0; 16][..width],
                policy,
            )
            .map_err(|r| CaStage::Agreement.failure(r.into()))?;
            previous
                .restart(keys)
                .map_err(|r| CaStage::Agreement.failure(r.into()))?;
            Ok(())
        })();
        if let Err(error) = result {
            previous.terminate();
            return Err(error);
        }
        Ok(CaSession {
            channel: previous,
            key_id: self.key_id,
            suite: self.suite,
            compressed: self.compressed,
        })
    }
}
impl CaSession {
    pub(crate) fn card_channel(&mut self) -> &mut SecureMessagingSession {
        &mut self.channel
    }
    pub fn key_id(&self) -> Option<u32> {
        *self.key_id
    }

    pub fn suite(&self) -> CaSuite {
        self.suite
    }
    pub fn compressed_public_key(&self) -> &[u8] {
        self.compressed.expose_secret()
    }
    /// Confirm possession through new-key secure messaging (ICAO 9303-11 6.2).
    /// The eMRTD application must remain selected. READ BINARY by DG14 SFI
    /// checks its known tag without retaining additional identity data.
    pub fn confirm(
        mut self,
        transport: &mut impl CaTransport,
    ) -> Result<ConfirmedCaSession, CaError> {
        let result = exchange(transport, &mut self.channel, &[0, 0xb0, 0x8e, 0, 1]);
        match result {
            Ok(response) if response.status_word() == 0x9000 && response.data() == [0x6e] => {
                Ok(ConfirmedCaSession { session: self })
            }
            Ok(response) => {
                self.channel.terminate();
                Err(
                    CaStage::Confirmation.failure(if response.status_word() != 0x9000 {
                        R::Denied(response.status_word())
                    } else {
                        R::Confirmation
                    }),
                )
            }
            Err(reason) => {
                self.channel.terminate();
                Err(CaStage::Confirmation.failure(reason))
            }
        }
    }
    pub fn into_channel(self) -> SecureMessagingSession {
        self.channel
    }
}
impl zeroize::ZeroizeOnDrop for CaSession {}
/// In-process key confirmation. Transfer of this result is not a remotely
/// verifiable proof; use the consuming server challenge for server decisions.
pub struct ConfirmedCaSession {
    session: CaSession,
}
impl ConfirmedCaSession {
    pub(crate) fn card_channel(&mut self) -> &mut SecureMessagingSession {
        self.session.card_channel()
    }
    pub(crate) fn into_ta_parts(self) -> (SecureMessagingSession, SecretBytes) {
        (self.session.channel, self.session.compressed)
    }
    pub fn key_id(&self) -> Option<u32> {
        self.session.key_id()
    }

    pub fn suite(&self) -> CaSuite {
        self.session.suite
    }
    pub fn compressed_public_key(&self) -> &[u8] {
        self.session.compressed_public_key()
    }
    pub fn into_channel(self) -> SecureMessagingSession {
        self.session.channel
    }
}
impl zeroize::ZeroizeOnDrop for ConfirmedCaSession {}
fn exchange(
    transport: &mut impl CaTransport,
    channel: &mut SecureMessagingSession,
    command: &[u8],
) -> Result<crate::security::secure_messaging::SecureMessagingResponse, R> {
    let wrapped = channel.wrap_apdu(command)?;
    let mut buffer = Zeroizing::new([0; MAX_CA_RESPONSE_BYTES]);
    let size = transport
        .transmit(wrapped.encoded(), &mut buffer[..])
        .map_err(R::Transport)?;
    if !(2..=MAX_CA_RESPONSE_BYTES).contains(&size) {
        return Err(R::Length);
    }
    Ok(channel.unwrap_response(buffer.get(..size).ok_or(R::Length)?)?)
}
