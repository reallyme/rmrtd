// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![deny(clippy::dbg_macro, clippy::print_stdout, clippy::print_stderr)]

#[path = "define_algorithm_identifiers.rs"]
mod algorithm_identifiers;
#[path = "define_ber_tlv_error.rs"]
mod ber_tlv_error;
#[path = "define_challenge_identifiers.rs"]
mod challenge_identifiers;
#[path = "define_data_group_error.rs"]
mod data_group_error;
#[path = "define_error_reason.rs"]
mod error_reason;
#[path = "define_lds_error.rs"]
mod lds_error;
#[path = "define_lds_file_id.rs"]
mod lds_file_id;
#[path = "passport/mod.rs"]
pub mod passport;
#[path = "define_sensitive_bytes.rs"]
mod sensitive_bytes;
pub use sensitive_bytes::SensitiveBytes;
#[path = "define_passport_error.rs"]
mod passport_error;
#[path = "define_secure_messaging_error.rs"]
mod secure_messaging_error;
#[path = "define_trust_identifiers.rs"]
mod trust_identifiers;
#[path = "define_validation_context.rs"]
mod validation_context;
#[path = "define_validation_context_display.rs"]
mod validation_context_display;

#[path = "define_shared.rs"]
mod shared;
pub use shared::{ErrorReason, SecretText, SharedError};

#[path = "define_mrz_error.rs"]
mod mrz_error;

#[path = "define_detail_error.rs"]
mod detail_error;

#[path = "define_biometric_error.rs"]
mod biometric_error;
#[path = "define_cms_error.rs"]
mod cms_error;
#[path = "define_common_biometric_error.rs"]
mod common_biometric_error;
#[path = "define_displayed_image_error.rs"]
mod displayed_image_error;
#[path = "define_face_error.rs"]
mod face_error;
#[path = "define_finger_error.rs"]
mod finger_error;
#[path = "define_iris_error.rs"]
mod iris_error;
#[path = "define_modern_face_error.rs"]
mod modern_face_error;
#[path = "define_modern_finger_error.rs"]
mod modern_finger_error;
#[path = "define_modern_iris_error.rs"]
mod modern_iris_error;
#[path = "define_security_info_error.rs"]
mod security_info_error;

#[path = "define_primitive_error.rs"]
pub mod primitive_error;
pub use primitive_error::PrimitiveErrorReason;
