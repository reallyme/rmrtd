// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::SecureMessagingSuite;
use rmrtd_core::active_authentication::{AaCommand, AaKey, AaNonce, AaPolicy, AaResponse};
use rmrtd_core::active_authentication::{
    AaTransport, AaTransportErrorReason, collect_active_authentication,
};
use rmrtd_core::dg::dg15::validate_dg15_with_provider;
use rmrtd_crypto::active_authentication::SoftwareAaCrypto;

struct Transport<'a>(&'a [u8]);
impl AaTransport for Transport<'_> {
    fn transmit(
        &mut self,
        _command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, AaTransportErrorReason> {
        if self.0.len() > response.len() {
            return Ok(usize::MAX);
        }
        response[..self.0.len()].copy_from_slice(self.0);
        Ok(self.0.len())
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let _ = validate_dg15_with_provider(data, &SoftwareAaCrypto);
    if let (Ok(key), Ok(nonce)) = (
        AaKey::parse(
            include_bytes!("../../../vectors/active_authentication/rsa_2048_dg15.der"),
            None,
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto,
        ),
        AaNonce::from_slice(&[0; 8]),
    ) {
        let _ = collect_active_authentication(&key, &nonce, None, &mut Transport(data));
    }
    let key = AaKey::parse(
        data,
        None,
        AaPolicy::AllowReducedStrengthRsa,
        &SoftwareAaCrypto,
    );
    if let Ok(key) = key
        && let Ok(nonce) = AaNonce::from_slice(&[0; 8])
    {
        for suite in [
            None,
            Some(SecureMessagingSuite::Aes128),
            Some(SecureMessagingSuite::TripleDes),
        ] {
            let _ = AaCommand::new(&key, &nonce, suite);
        }
    }
    // Split at an untrusted length so corpus mutations reach both framing and
    // evidence verification, without an unbounded RSA key supplied by input.
    let Some(prefix) = data.get(..2) else {
        return;
    };
    let Ok(encoded) = <[u8; 2]>::try_from(prefix) else {
        return;
    };
    let Some(end) = usize::from(u16::from_be_bytes(encoded)).checked_add(2) else {
        return;
    };
    let (Some(dg15), Some(rest)) = (data.get(2..end), data.get(end..)) else {
        return;
    };
    let Some(nonce) = rest.get(..8) else {
        return;
    };
    let Some(signature) = rest.get(8..) else {
        return;
    };
    if let (Ok(key), Ok(response)) = (
        AaKey::parse(
            dg15,
            None,
            AaPolicy::AllowReducedStrengthRsa,
            &SoftwareAaCrypto,
        ),
        AaResponse::new(nonce, signature),
    ) {
        let _ = key.verify_response(&response, &SoftwareAaCrypto);
    }
});
