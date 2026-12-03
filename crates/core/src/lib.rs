// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![deny(clippy::dbg_macro, clippy::print_stdout, clippy::print_stderr)]

#[path = "define_active_authentication.rs"]
pub mod active_authentication;
#[path = "bac/mod.rs"]
pub mod bac;
#[path = "define_card_io.rs"]
pub mod card_io;
#[path = "encode_claims.rs"]
pub mod cbor;
#[cfg(feature = "host-crypto")]
#[path = "verify_challenge.rs"]
pub mod challenge;
#[path = "define_chip_authentication.rs"]
pub mod chip_authentication;
#[path = "dg/mod.rs"]
pub mod dg;
#[path = "errors/mod.rs"]
pub mod errors;
#[cfg(feature = "host-crypto")]
#[path = "read_file.rs"]
mod file_io;
#[path = "report_events.rs"]
pub mod logging;
#[path = "protect_memory.rs"]
pub mod memory;
mod metadata;
#[path = "define_models.rs"]
pub mod models;
#[path = "pace/mod.rs"]
pub mod pace;
#[path = "parsing/mod.rs"]
pub mod parsing;
#[path = "encrypt_photo.rs"]
pub mod photo;
#[cfg(feature = "host-crypto")]
mod read_issuance_evidence;
#[path = "security/mod.rs"]
pub mod security;
#[path = "sod/mod.rs"]
pub mod sod;
#[path = "define_terminal_authentication.rs"]
pub mod terminal_authentication;
#[cfg(feature = "host-crypto")]
#[path = "validator/mod.rs"]
pub mod validator;

pub use bac::{BacDeniedError, BacKey, BacKeyError, BacKeySpec};
pub use cbor::{
    ClaimsCborArtifacts, build_proto_claims_cbor_at, build_proto_claims_record_at,
    parse_claims_cbor,
};
#[cfg(feature = "host-crypto")]
pub use challenge::{
    ChallengeKind, ChallengePolicy, ServerChallenge, invalidate_challenge, issue_server_challenge,
    issue_server_challenge_with_rng, mark_challenge_consumed, verify_request_challenge_binding,
};
pub use dg::base::DataGroupBuffer;
pub use dg::com::{ComValidation, validate_com};
pub use dg::hash::{
    DataGroupHash, compare_data_group_hash, compute_and_compare_data_group_hash,
    compute_data_group_digest_for_oid,
};
#[cfg(feature = "host-crypto")]
pub use dg::parser::{
    DataGroupValidationResult, ParsedDataGroup, data_group_name_by_tag, parse_data_group,
};
#[cfg(feature = "host-crypto")]
pub use dg::{
    dg1::Dg1Validation, dg2::Dg2Validation, dg5::Dg5Validation, dg7::Dg7Validation,
    dg11::Dg11Validation, dg12::Dg12Validation, dg14::Dg14Validation, dg15::Dg15Validation,
};
pub use errors::{
    ChallengeId, CountryCode3, CrlFreshness, DataGroupId, DataGroupValidationError, DigestValue,
    DscResolutionMethod, FingerprintSha256, IssuerHashSha256, PassportValidationError,
    RevocationIndeterminateReason, RevocationStatus, SecureMessagingError, SecureMessagingKeyPhase,
    SecureMessagingOperation, SerialBytes, SessionIdFingerprint, SkiBytes, TrustStorePath,
    TruststoreArtifactKind, TruststoreIndexKind, UnixTimeSeconds,
};
pub use logging::{
    AuditEvent, SessionCorrelationId, audit_event, audit_failure, create_audit_record,
};
pub use memory::{
    ActiveAuthPublicKey, FixedSecret8, FixedSecret16, FixedSecret24, FixedSecret32, MrzDate6,
    SensitiveBytes, SensitiveText, sensitive_bytes_from_slice_limited,
    sensitive_text_from_utf8_limited,
};
pub use models::{
    FaceImageColorSpace, FaceImageDataType, FaceImageExpression, FaceImageEyeColor,
    FaceImageFeatures, FaceImageHairColor, FaceImageInfo, FaceImageInfoCodes, FaceImageSourceType,
    FaceImageType, ImageMimeType, ImageType, PassportClaims,
};
#[cfg(feature = "host-crypto")]
pub use pace::{
    PaceCipherAlgorithm, PaceDigestAlgorithm, PaceDomainParameterInfo,
    PaceDomainParameterInfoError, PaceInfo, PaceInfoError, PaceKeyAgreementAlgorithm,
    PaceMappingType,
};
pub use pace::{
    PaceKeyReference, PaceKeySpec, PaceKeySpecError, PaceProtocolError, PaceSecretKeyAlgorithm,
    PaceSecretKeySpec,
};
pub use photo::{
    PHOTO_NONCE_LEN, PhotoCredentialArtifact, PhotoCredentialReference, PhotoEncryptionAlgorithm,
    VerifiedPhoto, VerifiedPhotoArtifact, encrypt_photo_for_credential, encrypt_verified_photo_dg2,
    verify_verified_photo_binding,
};
#[cfg(feature = "host-crypto")]
pub use rmrtd_crypto::openssl_convert::{
    pkcs7_der_to_pem, pkcs7_signer_cert_summaries, public_key_der_to_pem, x509_der_to_pem,
};
pub use rmrtd_crypto::protocol_primitives::{
    aes_cbc_decrypt_nopad, aes_cbc_encrypt_nopad, aes_ecb_encrypt_nopad, calc_hash,
    decode_asn1_length, decode_oid_der, des_cbc_decrypt_nopad, des_cbc_encrypt_nopad,
    des_ecb_encrypt_nopad, encode_asn1_length, encode_oid_data_object_80, encode_oid_der,
    generate_secure_random_bytes, int_to_bytes, pad_iso9797_method2, triple_des_cbc_decrypt_nopad,
    triple_des_cbc_encrypt_nopad, unpad_iso9797_method2, unwrap_data_object, wrap_data_object,
    xor_bytes,
};
#[cfg(feature = "host-crypto")]
pub use rmrtd_crypto::x509::{CertificateItem, X509CertificateSummary};
pub use security::card_security::{CardSecurity, CardSecurityError};
pub use security::secure_messaging::{
    CommandApduView, ExpectedLength, SecureMessagingErrorReason, SecureMessagingKeys,
    SecureMessagingPolicy, SecureMessagingResponse, SecureMessagingSession, SecureMessagingSuite,
    WrappedCommand,
};
#[cfg(feature = "host-crypto")]
pub use security::{
    ActiveAuthenticationInfo, CardAccess, CardAccessError, ChipAuthenticationInfo,
    ChipAuthenticationPublicKeyInfo, EfdirInfo, SecurityInfo, SecurityInfoError,
    TerminalAuthenticationInfo,
};
#[cfg(feature = "host-crypto")]
pub use sod::validation::{
    SodCmsComponents, SodSignerIdentifier, extract_sod_signer_certificate_der,
    parse_sod_cms_components, verify_sod_signed_attributes_and_extract_content,
};
#[cfg(feature = "host-crypto")]
pub use sod::{
    trust_store::{CscaCertificate, CscaTrustStore},
    validation::{SodTrustPrecheck, SodValidation},
};
#[cfg(feature = "host-crypto")]
pub use validator::full::{
    CertificateRevocationCheckReport, FullPassportValidationReport,
    check_document_signing_certificate_revocation_for_sod_with_trust_store,
    check_document_signing_certificate_revocation_for_sod_with_trust_store_at,
    check_document_signing_certificate_revocation_with_default_master_list,
    check_document_signing_certificate_revocation_with_master_list,
    check_document_signing_certificate_revocation_with_trust_store,
    has_cert_been_revoked_for_sod_with_trust_store, has_cert_been_revoked_with_default_master_list,
    has_cert_been_revoked_with_master_list, has_cert_been_revoked_with_trust_store,
    validate_request_fully_with_challenge_and_trust_store,
    validate_request_fully_with_default_master_list, validate_request_fully_with_master_list,
    validate_request_fully_with_trust_store, validate_request_fully_with_trust_store_at,
    verify_rsa_iso9796_2_signature_with_public_key_pem,
};
#[cfg(feature = "host-crypto")]
pub use validator::request::{
    AntiClonePolicyMatrix, AntiClonePolicyPath, DerivedPassportIdentity, RequestValidationReport,
    determine_anti_clone_policy, validate_high_assurance_anti_clone_requirements,
    validate_issuance_request, validate_issuance_request_with_default_master_list,
    validate_issuance_request_with_master_list, validate_issuance_request_with_trust_store,
    validate_mrz_check_digit, validate_request_against_claims,
    validate_request_against_claims_with_default_master_list,
    validate_request_against_claims_with_master_list,
    validate_request_against_claims_with_trust_store,
};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::crl::{
    CrlByIssuerIndex, CrlEntry, RevokedSerialIndex, crl_entry_from_der,
    revoked_serials_from_crl_der,
};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::dn::{issuer_hash_from_certificate_der, issuer_hash_from_crl_der};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::dsc::{DscBySkiIndex, DscEntry, dsc_entry_from_der};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::revocation::{
    RevocationPolicy, RevocationPolicyMode, evaluate_dsc_revocation, resolve_dsc_for_sod_signer,
};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::serial::{serial_bytes_from_hex, serial_bytes_from_raw};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::ski::{
    extract_aki_from_certificate_der, extract_ski_from_certificate_der,
};
#[cfg(feature = "host-crypto")]
pub use validator::truststore::store::{IcaoTruststore, load_icao_truststore};
