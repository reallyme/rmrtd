// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaErrorReason as R, AaKey, AaNonce, AaResponse, AaTransportErrorReason};
use crate::security::secure_messaging::{SecureMessagingSession, SecureMessagingSuite};
use zeroize::Zeroizing;

pub const MAX_AA_RESPONSE_BYTES: usize = 1088;
/// Borrowed sensitive wire data must not be logged or retained by the adapter.
pub trait AaTransport {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, AaTransportErrorReason>;
}
pub struct AaCommand {
    encoded: Zeroizing<[u8; 17]>,
    length: usize,
}
impl AaCommand {
    pub fn new(
        key: &AaKey,
        nonce: &AaNonce,
        messaging: Option<SecureMessagingSuite>,
    ) -> Result<Self, R> {
        let signature = key.parameters().signature_bytes()?;
        let response_data = if let Some(suite) = messaging {
            let block = if suite == SecureMessagingSuite::TripleDes {
                8_usize
            } else {
                16
            };
            let padded = signature
                .checked_div(block)
                .and_then(|n| n.checked_add(1))
                .and_then(|n| n.checked_mul(block))
                .ok_or(R::Arithmetic)?;
            let ciphertext = padded.checked_add(1).ok_or(R::Arithmetic)?;
            let length_octets = if ciphertext <= 127 {
                1_usize
            } else if ciphertext <= 255 {
                2
            } else {
                3
            };
            // DO87 plus DO99 and the eight-byte DO8E; outer SW is not Le data.
            ciphertext
                .checked_add(1)
                .and_then(|n| n.checked_add(length_octets))
                .and_then(|n| n.checked_add(14))
                .ok_or(R::Arithmetic)?
        } else {
            signature
        };
        let extended = response_data > 256;
        let mut encoded = Zeroizing::new([0; 17]);
        encoded[..4].copy_from_slice(&[0, 0x88, 0, 0]);
        let length = if extended {
            encoded[6] = 8;
            encoded[7..15].copy_from_slice(nonce.bytes());
            17
        } else {
            encoded[4] = 8;
            encoded[5..13].copy_from_slice(nonce.bytes());
            14
        };
        Ok(Self { encoded, length })
    }
    pub fn encoded(&self) -> &[u8] {
        &self.encoded[..self.length]
    }
}
impl zeroize::ZeroizeOnDrop for AaCommand {}
/// ICAO 9303-11 6.1.1/6.1.3: one INTERNAL AUTHENTICATE invocation,
/// protected by the existing channel, with success status 9000 only.
pub fn collect_active_authentication(
    key: &AaKey,
    nonce: &AaNonce,
    mut channel: Option<&mut SecureMessagingSession>,
    transport: &mut impl AaTransport,
) -> Result<AaResponse, R> {
    let result = (|| {
        let suite = channel.as_ref().map(|s| s.suite()).transpose()?;
        let command = AaCommand::new(key, nonce, suite)?;
        let wrapped = channel
            .as_mut()
            .map(|s| s.wrap_apdu(command.encoded()))
            .transpose()?;
        let encoded = wrapped
            .as_ref()
            .map_or_else(|| command.encoded(), |v| v.encoded());
        let mut buffer = Zeroizing::new([0; MAX_AA_RESPONSE_BYTES]);
        let length = transport
            .transmit(encoded, &mut buffer[..])
            .map_err(R::Transport)?;
        if !(2..=MAX_AA_RESPONSE_BYTES).contains(&length) {
            return Err(R::Length);
        }
        let raw = buffer.get(..length).ok_or(R::Length)?;
        if let Some(channel) = channel.as_mut() {
            let response = channel.unwrap_response(raw)?;
            if response.status_word() != 0x9000 {
                return Err(R::Denied(response.status_word()));
            }
            collect_response(key, nonce, response.data())
        } else {
            let split = length.checked_sub(2).ok_or(R::Arithmetic)?;
            let status = u16::from_be_bytes(
                <[u8; 2]>::try_from(raw.get(split..).ok_or(R::Length)?).map_err(|_| R::Length)?,
            );
            if status != 0x9000 {
                return Err(R::Denied(status));
            }
            collect_response(key, nonce, raw.get(..split).ok_or(R::Length)?)
        }
    })();
    // Local terminal-failure policy: an ambiguous exchange cannot leave keys
    // and counters reusable, and authentication is never retried here.
    if result.is_err()
        && let Some(channel) = channel
    {
        channel.terminate();
    }
    result
}

fn collect_response(key: &AaKey, nonce: &AaNonce, signature: &[u8]) -> Result<AaResponse, R> {
    // ICAO 9303-11 6.1.2.2/6.1.2.3 fix the RSA modulus width and the
    // plain EC r||s width. This checks shape, never signature validity.
    if signature.len() != key.parameters().signature_bytes()? {
        return Err(R::Length);
    }
    AaResponse::new(nonce.bytes(), signature)
}
