// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
#[path = "pace/test_boundaries.rs"]
mod boundaries;
#[cfg(feature = "host-crypto")]
#[path = "pace/test_cam.rs"]
mod cam;
#[path = "pace/test_integrated.rs"]
mod integrated;
#[path = "pace/test_ownership.rs"]
mod ownership;
#[path = "pace/test_passwords.rs"]
mod passwords;
#[path = "pace/test_rejection.rs"]
mod rejection;
#[path = "pace/test_standards.rs"]
mod standards;
#[path = "pace/test_support.rs"]
mod support;
#[path = "pace/test_transport.rs"]
mod transport;
