// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "test_chain.rs"]
mod chain;

#[path = "test_metadata.rs"]
mod metadata;

#[path = "test_protocol.rs"]
mod protocol;

#[path = "test_wire_support.rs"]
mod wire_support;

#[allow(dead_code)]
#[path = "../pace/test_support.rs"]
mod pace_support;

#[path = "build_fixtures.rs"]
mod build_fixtures;

use build_fixtures::{TestErrorReason, cases, decoded_chain, hex, policy, today, validate};
