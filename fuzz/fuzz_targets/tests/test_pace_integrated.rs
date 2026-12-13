// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::pace::{
    PaceKeySpec, PaceParameterReference, PacePasswordPolicy, PacePolicy, PaceStart, PaceStaticKey,
    PaceSuite,
};
use rmrtd_core::security::infos::StandardDomain;
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};

const FIXTURES: &[u8] = include_bytes!("../../../vectors/pace/integrated_fuzz.bin");

struct Fixture<'a> {
    domain: u8,
    cipher: u8,
    entropy: [&'a [u8]; 2],
    responses: [&'a [u8]; 5],
}

fn frame<'a>(source: &mut &'a [u8]) -> Option<&'a [u8]> {
    let header = source.get(..2)?;
    let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let end = 2usize.checked_add(length)?;
    let value = source.get(2..end)?;
    *source = source.get(end..)?;
    Some(value)
}

fn fixture(index: u8) -> Option<Fixture<'static>> {
    let mut source = FIXTURES.strip_prefix(b"IM01")?;
    for position in 0..52 {
        let header = source.get(..2)?;
        let (domain, cipher) = (header[0], header[1]);
        source = source.get(2..)?;
        let entropy = [frame(&mut source)?, frame(&mut source)?];
        let responses = [
            frame(&mut source)?,
            frame(&mut source)?,
            frame(&mut source)?,
            frame(&mut source)?,
            frame(&mut source)?,
        ];
        if position == index % 52 {
            return Some(Fixture {
                domain,
                cipher,
                entropy,
                responses,
            });
        }
    }
    None
}

struct Entropy<'a> {
    values: &'a [&'a [u8]],
}
impl SecureRandom for Entropy<'_> {
    fn fill_secure(&mut self, output: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        let error = CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE;
        let Some((value, rest)) = self.values.split_first() else {
            return Err(error);
        };
        if value.len() != output.len() {
            return Err(error);
        }
        output.copy_from_slice(value);
        self.values = rest;
        Ok(())
    }
}

fn start(row: &Fixture<'_>) -> Option<PaceStart> {
    let branch = if row.domain < 3 { 3 } else { 4 };
    let suite = PaceSuite::new(
        &[4, 0, 127, 0, 7, 2, 2, 4, branch, row.cipher],
        StandardDomain::from_id(u32::from(row.domain)).ok()?,
        PacePolicy::AllowReducedStrength,
    )
    .ok()?;
    let password = PaceKeySpec::create_can_key("123456").ok()?;
    let key = PaceStaticKey::derive(suite, &password, PacePasswordPolicy::MrzOrCan).ok()?;
    Some(PaceStart::new(key, PaceParameterReference::Include))
}

fuzz_target!(|input: &[u8]| {
    let Some((&index, rest)) = input.split_first() else {
        return;
    };
    let Some((&mode, data)) = rest.split_first() else {
        return;
    };
    let Some(row) = fixture(index) else {
        return;
    };
    let Some(start) = start(&row) else {
        return;
    };
    let stage = usize::from(mode % 5);
    let response = |index: usize| {
        if stage == index {
            data
        } else {
            row.responses[index]
        }
    };
    let mut rng = Entropy {
        values: &row.entropy,
    };
    let Ok(nonce) = start.accept(response(0)) else {
        return;
    };
    let Ok(mapping) = nonce.accept(response(1), &mut rng) else {
        return;
    };
    let _ = mapping.command();
    let Ok(agreement) = mapping.accept(response(2), &mut rng) else {
        return;
    };
    let _ = agreement.command();
    let Ok(authentication) = agreement.accept(response(3)) else {
        return;
    };
    let _ = authentication.command();
    let _ = authentication.finish(response(4));
});
