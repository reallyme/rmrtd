// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "validation/parse_cms.rs"]
mod cms;
pub use cms::parse_sod_cms_components;
#[path = "validation/inspect.rs"]
mod inspection;
use crate::memory::SensitiveBytes;
pub use inspection::{
    extract_sod_signer_certificate_der, validate_sod, validate_sod_with_trust_precheck,
    verify_sod_signed_attributes_and_extract_content,
};
pub const SOD_TAG: u32 = 0x77;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SodValidation {
    pub signed_data_length: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SodTrustPrecheck {
    pub signed_data_length: usize,
    pub trust_anchor_count: usize,
}

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SodCmsComponents {
    pub encapsulated_content: Vec<u8>,
    pub encapsulated_content_type_oid: String,
    pub encapsulated_content_digest_algorithm_oid: String,
    pub signer_digest_algorithm_oid: String,
    pub signed_attributes_der_set: Vec<u8>,
    pub message_digest_from_signed_attributes: SensitiveBytes,
    pub signature: Vec<u8>,
    pub signature_algorithm_oid: String,
    pub signature_algorithm_parameters_der: Option<Vec<u8>>,
    pub signer_public_key_spki_der: Vec<u8>,
    pub signer_identifier: SodSignerIdentifier,
}

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub enum SodSignerIdentifier {
    IssuerAndSerialNumber {
        issuer_der: Vec<u8>,
        serial_number_der: Vec<u8>,
    },
    SubjectKeyIdentifier(SensitiveBytes),
}

impl std::fmt::Debug for SodSignerIdentifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SodSignerIdentifier([REDACTED])")
    }
}

impl std::fmt::Debug for SodCmsComponents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SodCmsComponents([REDACTED])")
    }
}
