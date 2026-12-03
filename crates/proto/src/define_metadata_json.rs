// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
// Buffa emits explicit defaults and dispatch matches for empty messages.
#![allow(clippy::derivable_impls, clippy::match_single_binding)]

include!(concat!(
    env!("OUT_DIR"),
    "/reallyme.rmrtd.metadata.v1.metadata.rs"
));
