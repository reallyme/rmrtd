// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
// These helpers contain public synthetic vectors only. Reuse the established
// entropy/fixture readers, without importing the protocol test functions.
#[allow(dead_code)]
#[path = "bac/test_support.rs"]
mod bac_support;
#[path = "card_io/mod.rs"]
mod card_io;
#[allow(dead_code)]
#[path = "pace/test_support.rs"]
mod pace_support;
