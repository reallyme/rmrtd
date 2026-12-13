// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::{
    CommandApduView, SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession,
    SecureMessagingSuite,
};

fn channel(suite: SecureMessagingSuite, reset: bool) -> Option<SecureMessagingSession> {
    let (size, width) = match suite {
        SecureMessagingSuite::TripleDes => (24, 8),
        SecureMessagingSuite::Aes128 => (16, 16),
        SecureMessagingSuite::Aes192 => (24, 16),
        SecureMessagingSuite::Aes256 => (32, 16),
    };
    let mut key = [0_u8; 32];
    let mut authentication = [0_u8; 32];
    for ((out, auth), value) in key.iter_mut().zip(&mut authentication).zip(0_u8..32) {
        *out = value;
        *auth = value.saturating_add(32);
    }
    if suite == SecureMessagingSuite::TripleDes {
        key[..24].copy_from_slice(&[
            0x97, 0x9e, 0xc1, 0x3b, 0x1c, 0xbf, 0xe9, 0xdc, 0xd0, 0x1a, 0xb0, 0xfe, 0xd3, 0x07,
            0xea, 0xe5, 0x97, 0x9e, 0xc1, 0x3b, 0x1c, 0xbf, 0xe9, 0xdc,
        ]);
        authentication[..24].copy_from_slice(&[
            0xf1, 0xcb, 0x1f, 0x1f, 0xb5, 0xad, 0xf2, 0x08, 0x80, 0x6b, 0x89, 0xdc, 0x57, 0x9d,
            0xc1, 0xf8, 0xf1, 0xcb, 0x1f, 0x1f, 0xb5, 0xad, 0xf2, 0x08,
        ]);
    }
    let counter = if reset {
        &[0; 16][..width]
    } else if width == 8 {
        &[0x88, 0x70, 0x22, 0x12, 0x0c, 0x06, 0xc2, 0x28][..]
    } else {
        &[
            0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        ][..]
    };
    SecureMessagingKeys::new(
        suite,
        &key[..size],
        &authentication[..size],
        counter,
        SecureMessagingPolicy::AllowTripleDes,
    )
    .ok()
    .map(SecureMessagingSession::new)
}
fuzz_target!(|data: &[u8]| {
    let _ = CommandApduView::parse(data);
    for suite in [
        SecureMessagingSuite::TripleDes,
        SecureMessagingSuite::Aes128,
        SecureMessagingSuite::Aes192,
        SecureMessagingSuite::Aes256,
    ] {
        if let Some(mut session) = channel(suite, false) {
            let _ = session.wrap_apdu(data);
            session.terminate();
            let _ = session.wrap_apdu(&[0, 0xb0, 0, 0, 4]);
        }
        for reset in [false, true] {
            let Some(mut session) = channel(suite, reset) else {
                continue;
            };
            let _ = session.wrap_apdu(&[0, 0xb0, 0, 0, 0]);
            let _ = session.unwrap_response(data);
            let _ = session.wrap_apdu(&[0, 0xb0, 0, 0, 4]);
            let _ = session.unwrap_response(data);
        }
    }
});
