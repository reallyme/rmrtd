// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
#[path = "cms/test_lds.rs"]
mod lds;
#[path = "cms/test_parsing.rs"]
mod parsing;
#[path = "cms/test_support.rs"]
mod support;
#[path = "cms/test_verification.rs"]
mod verification;

#[path = "cms/test_algorithms.rs"]
mod algorithms;
#[path = "cms/test_properties.rs"]
mod properties;

#[path = "cms/test_crl.rs"]
mod crl;
