// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
#[path = "face_record/test_framing.rs"]
mod framing;
#[path = "face_record/test_integration.rs"]
mod integration;
#[path = "face_record/test_metadata.rs"]
mod metadata;
#[path = "face_record/test_ownership.rs"]
mod ownership;
#[path = "face_record/test_read_budgets.rs"]
mod read_budgets;
#[path = "face_record/test_read_record.rs"]
mod reading;
#[path = "face_record/test_support.rs"]
mod support;
