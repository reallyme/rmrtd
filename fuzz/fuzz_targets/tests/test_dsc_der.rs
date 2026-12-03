// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use rmrtd_core::dsc_entry_from_der;

fuzz_target!(|data: &[u8]| {
    let _ = dsc_entry_from_der(data);
});
