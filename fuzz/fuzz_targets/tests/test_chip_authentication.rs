// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::chip_authentication::{
    CaCommandMode, CaKey, CaPolicy, CaSelection, CaTransport, CaTransportErrorReason, CaWireMode,
};
use rmrtd_core::{
    SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession, SecureMessagingSuite,
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
struct Random;
impl SecureRandom for Random {
    fn fill_secure(&mut self, out: &mut [u8], _purpose: RngOutputKind) -> Result<(), CryptoError> {
        out.fill(0);
        let Some(last) = out.last_mut() else {
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        };
        *last = 2;
        Ok(())
    }
}
struct Transport<'a>(&'a [u8]);
impl CaTransport for Transport<'_> {
    fn transmit(
        &mut self,
        _command: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CaTransportErrorReason> {
        let prefix = self.0.get(..2).ok_or(CaTransportErrorReason::Io)?;
        let count = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        if count == usize::from(u16::MAX) {
            return Ok(usize::MAX);
        }
        let end = 2usize
            .checked_add(count)
            .ok_or(CaTransportErrorReason::Io)?;
        let raw = self.0.get(2..end).ok_or(CaTransportErrorReason::Io)?;
        let destination = out.get_mut(..count).ok_or(CaTransportErrorReason::Io)?;
        destination.copy_from_slice(raw);
        self.0 = self.0.get(end..).ok_or(CaTransportErrorReason::Io)?;
        Ok(count)
    }
}
fuzz_target!(|data: &[u8]| {
    if data.len() > 16392 {
        return;
    }
    let oid = [4, 0, 127, 0, 7, 2, 2, 3, 2, 2];
    if let Ok(selection) = CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)
    {
        let _ = CaKey::parse(data, selection);
    }
    // The supplied response is bounded independently of parser-selected keys.
    // Sparse state probes exercise terminal failure without making every parser
    // mutation perform a complete public-key operation.
    if data.first() == Some(&0) && data.len() < 2048 {
        let fixed = include_bytes!("../../../vectors/chip_authentication/dg14_ec.der");
        if let (Ok(selection), Ok(keys)) = (
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly),
            SecureMessagingKeys::new(
                SecureMessagingSuite::Aes128,
                &[0x10; 16],
                &[0x20; 16],
                &[0; 16],
                SecureMessagingPolicy::ModernOnly,
            ),
        ) && let Ok(key) = CaKey::parse(fixed, selection)
            && let Ok(agreement) = key.start(&mut Random)
        {
            let mut transport = Transport(data.get(1..).unwrap_or(&[]));
            if let Ok(session) = agreement.establish(
                &mut transport,
                SecureMessagingSession::new(keys),
                CaWireMode::Extended,
            ) {
                let _ = session.confirm(&mut transport);
            }
        }
    }
});
