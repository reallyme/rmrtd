// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    MAX_PACE_RESPONSE_BYTES, PaceAuthorityReferences, PaceCamEvidence, PaceCommand, PaceError,
    PaceErrorReason as Reason, PaceStage, PaceStart, PaceTransportErrorReason, wire,
};
use crate::security::secure_messaging::SecureMessagingSession;
use rmrtd_crypto::random::SecureRandom;
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;

/// Injected transport. Return the count including SW1/SW2, never retain or log
/// either borrowed buffer, and report cancellation/disconnect as a typed error.
pub trait PaceTransport {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, PaceTransportErrorReason>;
}
/// Established channel with optional, still pending, CAM issuer verification.
pub struct PaceEstablished {
    channel: SecureMessagingSession,
    cam: Option<PaceCamEvidence>,
    authorities: PaceAuthorityReferences,
}
impl PaceEstablished {
    pub(crate) fn card_channel(&mut self) -> &mut SecureMessagingSession {
        &mut self.channel
    }
    pub fn into_parts(
        self,
    ) -> (
        SecureMessagingSession,
        Option<PaceCamEvidence>,
        PaceAuthorityReferences,
    ) {
        (self.channel, self.cam, self.authorities)
    }
}
impl zeroize::ZeroizeOnDrop for PaceEstablished {}

/// Drive the complete exchange without retrying authentication commands.
/// Ownership of an existing channel is consumed, so a failed/ambiguous restart
/// cannot leave a reusable old channel in the caller.
pub fn establish_pace(
    transport: &mut impl PaceTransport,
    rng: &mut impl SecureRandom,
    start: PaceStart,
    mut old_channel: Option<SecureMessagingSession>,
) -> Result<PaceEstablished, PaceError> {
    let result = (|| {
        let response = exchange(
            transport,
            &mut old_channel,
            start.command()?,
            PaceStage::Select,
        )?;
        let nonce = start.accept(&response)?;
        let response = exchange(
            transport,
            &mut old_channel,
            nonce.command()?,
            PaceStage::Nonce,
        )?;
        let mapping = nonce.accept(&response, rng)?;
        let response = exchange(
            transport,
            &mut old_channel,
            mapping.command()?,
            PaceStage::Mapping,
        )?;
        let agreement = mapping.accept(&response, rng)?;
        let response = exchange(
            transport,
            &mut old_channel,
            agreement.command()?,
            PaceStage::Agreement,
        )?;
        let authentication = agreement.accept(&response)?;
        let response = exchange(
            transport,
            &mut old_channel,
            authentication.command()?,
            PaceStage::Authentication,
        )?;
        let session = authentication.finish(&response)?;
        let (keys, cam, authorities) = session
            .into_parts()
            .map_err(|reason| PaceStage::Authentication.failure(reason))?;
        // ICAO 9303-11 9.8.2: exchange authenticated the final response with
        // the old keys/SSC before fresh agreement keys can reset the counter.
        let channel = match old_channel.take() {
            Some(mut previous) => {
                previous
                    .restart(keys)
                    .map_err(|reason| PaceStage::Authentication.failure(reason.into()))?;
                previous
            }
            None => SecureMessagingSession::new(keys),
        };
        Ok(PaceEstablished {
            channel,
            cam,
            authorities,
        })
    })();
    if result.is_err()
        && let Some(previous) = old_channel.as_mut()
    {
        previous.terminate();
    }
    result
}

fn exchange(
    transport: &mut impl PaceTransport,
    old: &mut Option<SecureMessagingSession>,
    command: PaceCommand,
    stage: PaceStage,
) -> Result<SensitiveBytes, PaceError> {
    let result = (|| {
        let wrapped = old
            .as_mut()
            .map(|channel| channel.wrap_apdu(command.encoded()))
            .transpose()?;
        let encoded = wrapped
            .as_ref()
            .map_or_else(|| command.encoded(), |value| value.encoded());
        let mut buffer = Zeroizing::new([0; MAX_PACE_RESPONSE_BYTES]);
        let length = transport
            .transmit(encoded, &mut buffer[..])
            .map_err(Reason::Transport)?;
        if !(2..=MAX_PACE_RESPONSE_BYTES).contains(&length) {
            return Err(Reason::Length);
        }
        let raw = buffer.get(..length).ok_or(Reason::Length)?;
        if let Some(channel) = old.as_mut() {
            let decoded = channel.unwrap_response(raw)?;
            wire::concatenate(&[decoded.data(), &decoded.status_word().to_be_bytes()])
        } else {
            wire::concatenate(&[raw])
        }
    })();
    result.map_err(|reason| stage.failure(reason))
}
