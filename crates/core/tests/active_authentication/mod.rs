// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "test_metadata.rs"]
mod metadata;

#[cfg(feature = "host-crypto")]
#[path = "test_server.rs"]
mod server;

#[path = "test_signatures.rs"]
mod signatures;

#[path = "test_transport.rs"]
mod transport;

#[path = "build_fixtures.rs"]
mod build_fixtures;
use rmrtd_core::active_authentication::{AaKey, AaPolicy, AaResponse};
use rmrtd_crypto::active_authentication::SoftwareAaCrypto;

use build_fixtures::{Case, TestErrorReason, bytes, case, cases, parse, portable_key, response};
