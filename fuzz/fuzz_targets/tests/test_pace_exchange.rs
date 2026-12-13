// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::pace::{
    PaceKeyReference, PaceKeySpec, PaceParameterReference, PacePasswordPolicy, PacePolicy,
    PaceStart, PaceStaticKey, PaceSuite,
};
use rmrtd_core::security::infos::StandardDomain;
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};

#[path = "pace_exchange/build_fixtures.rs"]
mod fixtures;

struct FixtureRandom {
    value: u8,
}
impl SecureRandom for FixtureRandom {
    fn fill_secure(&mut self, output: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        output.fill(0);
        let Some(last) = output.last_mut() else {
            return Err(CryptoError::PRIMITIVE_INVALID_LENGTH);
        };
        *last = self.value;
        self.value = 5;
        Ok(())
    }
}
fn start() -> Option<PaceStart> {
    let suite = PaceSuite::new(
        &[4, 0, 127, 0, 7, 2, 2, 4, 2, 2],
        StandardDomain::from_id(13).ok()?,
        PacePolicy::ModernOnly,
    )
    .ok()?;
    let password = PaceKeySpec::create_can_key("123456").ok()?;
    let key = PaceStaticKey::derive(suite, &password, PacePasswordPolicy::MrzOrCan).ok()?;
    Some(PaceStart::new(key, PaceParameterReference::Omit))
}
fuzz_target!(|input: &[u8]| {
    let Some((mode, data)) = input.split_first() else {
        return;
    };
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = PaceKeySpec::from_text(text, PaceKeyReference::Can);
        let _ = PaceKeySpec::from_text(text, PaceKeyReference::Pin);
        let _ = PaceKeySpec::create_mrz_key(text, "740812", "120415");
    }
    let Some(start) = start() else {
        return;
    };
    if mode % 5 == 0 {
        let _ = start.accept(data);
        return;
    }
    let Ok(nonce) = start.accept(fixtures::RESPONSES[0]) else {
        return;
    };
    let mut rng = FixtureRandom { value: 2 };
    if mode % 5 == 1 {
        let _ = nonce.accept(data, &mut rng);
        return;
    }
    let Ok(mapping) = nonce.accept(fixtures::RESPONSES[1], &mut rng) else {
        return;
    };
    if mode % 5 == 2 {
        let _ = mapping.accept(data, &mut rng);
        return;
    }
    let Ok(agreement) = mapping.accept(fixtures::RESPONSES[2], &mut rng) else {
        return;
    };
    if mode % 5 == 3 {
        let _ = agreement.accept(data);
        return;
    }
    if let Ok(authentication) = agreement.accept(fixtures::RESPONSES[3]) {
        let _ = authentication.finish(data);
    }
});
