// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::bac::{
    BacKey, BacPending, BacPolicy, BacRetryPolicy, BacStaticKeys, BacTransport,
    BacTransportErrorReason, establish_bac,
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
struct FixtureRandom;
impl SecureRandom for FixtureRandom {
    fn fill_secure(&mut self, output: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        let raw: &[u8] = match output.len() {
            8 => &[0x78, 0x17, 0x23, 0x86, 0x0c, 0x06, 0xc2, 0x26],
            16 => &[
                0x0b, 0x79, 0x52, 0x40, 0xcb, 0x70, 0x49, 0xb0, 0x1c, 0x19, 0xb3, 0x3e, 0x32, 0x80,
                0x4f, 0x0b,
            ],
            _ => {
                return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
            }
        };
        output.copy_from_slice(raw);
        Ok(())
    }
}
struct InputCard<'a> {
    input: &'a [u8],
    first: bool,
}
impl BacTransport for InputCard<'_> {
    fn transmit(
        &mut self,
        _command: &[u8],
        output: &mut [u8],
    ) -> Result<usize, BacTransportErrorReason> {
        let data = if self.first {
            self.first = false;
            &[0x46, 0x08, 0xf9, 0x19, 0x88, 0x70, 0x22, 0x12, 0x90, 0][..]
        } else {
            self.input
        };
        if data.len() > output.len() {
            return Ok(data.len());
        }
        output[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }
}
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = BacKey::new(text, "<<<<<<", "120415");
        let _ = BacKey::new("AB12", text, "120415");
        let _ = BacKey::from_keyboard_input(text, "740812", "120415");
    }
    let Ok(key) = BacKey::new("L898902C<", "690806", "940623") else {
        return;
    };
    if let Ok(keys) = BacStaticKeys::from_key(&key)
        && let Ok(pending) = BacPending::start(
            keys,
            BacPolicy::Enabled,
            &[0x46, 0x08, 0xf9, 0x19, 0x88, 0x70, 0x22, 0x12],
            &mut FixtureRandom,
        )
    {
        let _ = pending.finish(data);
    }
    if let Ok(keys) = BacStaticKeys::from_key(&key) {
        let _ = establish_bac(
            keys,
            BacPolicy::Enabled,
            BacRetryPolicy::CorrectedLeOnce,
            &mut FixtureRandom,
            &mut InputCard {
                input: data,
                first: true,
            },
        );
    }
});
