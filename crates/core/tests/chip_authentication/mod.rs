// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "test_metadata.rs"]
mod metadata;

#[cfg(feature = "host-crypto")]
#[path = "test_server.rs"]
mod server;

#[path = "test_transcript.rs"]
mod transcript;

#[path = "build_fixtures.rs"]
mod build_fixtures;
use rmrtd_core::chip_authentication::{CaCommandMode, CaErrorReason, CaKey, CaPolicy, CaSelection};

use build_fixtures::{
    Case, Random, TestErrorReason, Transport, bytes, case, cases, mode, old, parse,
    sign_equivalences, wire_mode, wires,
};
