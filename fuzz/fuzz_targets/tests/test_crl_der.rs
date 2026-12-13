// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use rmrtd_core::{crl_entry_from_der, revoked_serials_from_crl_der};

fuzz_target!(|data: &[u8]| {
    let _ = crl_entry_from_der(data);
    let _ = revoked_serials_from_crl_der(data);
});
