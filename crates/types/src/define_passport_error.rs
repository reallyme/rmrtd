// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::passport::{
    CmsAlgorithmContext, DataGroupId, DataGroupValidationError, ErrorReason, IssuerHashSha256,
    RevocationIndeterminateReason, SecureMessagingError, TrustStorePath, TruststoreArtifactKind,
    TruststoreIndexKind,
};
use thiserror::Error;
use time::UtcDateTime;

#[derive(Debug, Error)]
pub enum PassportValidationError {
    #[error("invalid signed security object: {0}")]
    SignedSecurityObject(#[from] crate::cms_error::CmsErrorReason),
    #[error("missing required field: {0}")]
    MissingField(crate::validation_context::ValidationContext),
    #[error("invalid field: {field} ({reason})")]
    InvalidField {
        field: crate::validation_context::ValidationContext,
        reason: ErrorReason,
    },
    #[error("invalid base64url for field: {field} ({reason})")]
    InvalidBase64 {
        field: crate::validation_context::ValidationContext,
        reason: ErrorReason,
    },
    #[error("invalid hash length for {field}: expected 32, got {actual}")]
    InvalidHashLength {
        field: crate::validation_context::ValidationContext,
        actual: usize,
    },
    #[error("CBOR encode error: {0}")]
    CborEncode(ErrorReason),
    #[error("CBOR decode error: {0}")]
    CborDecode(ErrorReason),
    #[error("JSON encode error: {0}")]
    JsonEncode(ErrorReason),
    #[error("digest mismatch for claims_cbor_sha256")]
    ClaimsDigestMismatch,
    #[error("digest mismatch for fingerprint_cbor_sha256")]
    FingerprintDigestMismatch,
    #[error("request validation failed: {0}")]
    Validation(ErrorReason),
    #[error("cannot decode ASN.1 length: {0}")]
    CannotDecodeAsn1Length(ErrorReason),
    #[error("invalid ASN.1 value: {0}")]
    InvalidAsn1Value(ErrorReason),
    #[error("invalid hash algorithm specified: {0}")]
    InvalidHashAlgorithmSpecified(ErrorReason),
    #[error("unsupported cipher algorithm: {0}")]
    UnsupportedCipherAlgorithm(ErrorReason),
    #[error("unsupported mapping type: {0}")]
    UnsupportedMappingType(ErrorReason),
    #[error("chip authentication failed: {0}")]
    ChipAuthenticationFailed(ErrorReason),
    #[error("invalid data passed: {0}")]
    InvalidDataPassed(ErrorReason),
    #[error("unsupported request: {0}")]
    UnsupportedRequest(ErrorReason),
    #[error("{group} validation failed: {source}")]
    DataGroupValidation {
        group: DataGroupId,
        #[source]
        source: DataGroupValidationError,
    },
    #[error("trust-store I/O failure at {path}: {reason}")]
    TrustStoreIo {
        path: TrustStorePath,
        reason: ErrorReason,
    },
    #[error("trust-store file is missing at {path}")]
    TrustStoreMissing { path: TrustStorePath },
    #[error("trust-store parse failure: {0}")]
    TrustStoreParse(ErrorReason),
    #[error("trust-store does not contain any certificate")]
    TrustStoreEmpty,
    #[error("X.509 parse failure in trust-store certificate #{index}: {reason}")]
    TrustStoreCertificateParse { index: usize, reason: ErrorReason },
    #[error("trust-store index is missing: {index:?}")]
    TruststoreIndexMissing { index: TruststoreIndexKind },
    #[error("trust-store index parse failure in {index:?}: {reason}")]
    TruststoreIndexParse {
        index: TruststoreIndexKind,
        reason: ErrorReason,
    },
    #[error("trust-store artifact is missing: {artifact:?} at {path}")]
    TruststoreArtifactMissing {
        artifact: TruststoreArtifactKind,
        path: TrustStorePath,
    },
    #[error("trust-store artifact parse failure in {artifact:?}: {reason}")]
    TruststoreArtifactParse {
        artifact: TruststoreArtifactKind,
        reason: ErrorReason,
    },
    #[error("document-signing-certificate resolution missing SKI/AKI linkage")]
    DscResolutionMissingSki,
    #[error("document-signing-certificate AKI/SKI mismatch")]
    DscResolutionAkiSkiMismatch,
    #[error("document-signing-certificate resolution is ambiguous")]
    DscResolutionAmbiguousMatch,
    #[error("document-signing-certificate resolution found no match")]
    DscResolutionNoMatch,
    #[error("CRL unavailable for issuer hash {issuer_hash}")]
    CrlUnavailable { issuer_hash: IssuerHashSha256 },
    #[error("CRL stale for issuer hash {issuer_hash}")]
    CrlStale { issuer_hash: IssuerHashSha256 },
    #[error("CRL time window invalid for issuer hash {issuer_hash}")]
    CrlTimeInvalid { issuer_hash: IssuerHashSha256 },
    #[error("revocation status indeterminate: {reason:?}")]
    RevocationIndeterminate {
        reason: RevocationIndeterminateReason,
    },
    #[error("CMS parse failure: {0}")]
    CmsParse(ErrorReason),
    #[error("CMS parse failure in {context}: {reason}")]
    CmsParseContext {
        context: crate::validation_context::ValidationContext,
        reason: ErrorReason,
    },
    #[error("CMS signature verification failure: {0}")]
    CmsVerification(ErrorReason),
    #[error("CMS signature verification failure in {context}: {reason}")]
    CmsVerificationContext {
        context: crate::validation_context::ValidationContext,
        reason: ErrorReason,
    },
    #[error("CMS signature verification failure in {context}: {reason} ({algorithm_context})")]
    CmsVerificationAlgorithmContext {
        context: crate::validation_context::ValidationContext,
        reason: ErrorReason,
        algorithm_context: CmsAlgorithmContext,
    },
    #[error("LDS SecurityObject parse failure: {0}")]
    LdsSecurityObjectParse(ErrorReason),
    #[error("unsupported SOD digest algorithm OID: {0}")]
    UnsupportedSodDigestAlgorithm(ErrorReason),
    #[error("SOD does not contain hash for DG{0}")]
    SodMissingDataGroupHash(u8),
    #[error("SOD hash mismatch for DG{dg_number}")]
    SodDataGroupHashMismatch { dg_number: u8 },
    #[error("DG15 public key parse failure: {0}")]
    Dg15PublicKeyParse(ErrorReason),
    #[error("active authentication verification failure: {0}")]
    ActiveAuthentication(ErrorReason),
    #[error("invalid LDS SecurityObject version: {0}")]
    LdsSecurityObjectVersion(u64),
    #[error("duplicate LDS SecurityObject hash entry for DG{0}")]
    LdsSecurityObjectDuplicateDataGroup(u8),
    #[error("protocol primitive error: {0}")]
    ProtocolPrimitive(ErrorReason),
    #[error("padding error: {0}")]
    Padding(ErrorReason),
    #[error("ASN.1 length error: {0}")]
    Asn1Length(ErrorReason),
    #[error("unsupported hash algorithm: {0}")]
    HashAlgorithmUnsupported(ErrorReason),
    #[error("challenge generation failure: {0}")]
    ChallengeGeneration(ErrorReason),
    #[error("challenge verification failure: {0}")]
    ChallengeVerification(ErrorReason),
    #[error("challenge expired at {expired_at} (now: {now})")]
    ChallengeExpired {
        expired_at: UtcDateTime,
        now: UtcDateTime,
    },
    #[error("challenge replay detected (consumed at {consumed_at})")]
    ChallengeReplay { consumed_at: UtcDateTime },
    #[error("challenge session mismatch")]
    ChallengeSessionMismatch {},
    #[error("X.509 processing error: {0}")]
    X509Processing(ErrorReason),
    #[error("X.509 processing error in {context}: {reason}")]
    X509ProcessingContext {
        context: crate::validation_context::ValidationContext,
        reason: ErrorReason,
    },
    #[error("secure messaging error: {0}")]
    SecureMessaging(#[source] SecureMessagingError),
}

impl PassportValidationError {
    #[must_use]
    pub fn stable_code(&self) -> &'static str {
        self.contract_reason().stable_code()
    }

    /// Return the schema-owned boundary reason without exposing error context.
    #[must_use]
    pub fn contract_reason(&self) -> rmrtd_proto::ValidationFailure {
        match self {
            Self::SignedSecurityObject(_) => {
                rmrtd_proto::ValidationFailure::CmsSecurityObjectInvalid
            }
            Self::MissingField(_) => rmrtd_proto::ValidationFailure::ReqMissingField,
            Self::InvalidField { .. } => rmrtd_proto::ValidationFailure::ReqInvalidField,
            Self::InvalidBase64 { .. } => rmrtd_proto::ValidationFailure::ReqInvalidBase64,
            Self::InvalidHashLength { .. } => rmrtd_proto::ValidationFailure::ReqInvalidHashLength,
            Self::CborEncode(_) => rmrtd_proto::ValidationFailure::ReqCborEncode,
            Self::CborDecode(_) => rmrtd_proto::ValidationFailure::ReqCborDecode,
            Self::JsonEncode(_) => rmrtd_proto::ValidationFailure::ReqJsonEncode,
            Self::ClaimsDigestMismatch => rmrtd_proto::ValidationFailure::ReqClaimsDigestMismatch,
            Self::FingerprintDigestMismatch => {
                rmrtd_proto::ValidationFailure::ReqFingerprintDigestMismatch
            }
            Self::Validation(_) => rmrtd_proto::ValidationFailure::ReqValidation,
            Self::CannotDecodeAsn1Length(_) => {
                rmrtd_proto::ValidationFailure::ReqCannotDecodeAsn1Length
            }
            Self::InvalidAsn1Value(_) => rmrtd_proto::ValidationFailure::ReqInvalidAsn1Value,
            Self::InvalidHashAlgorithmSpecified(_) => {
                rmrtd_proto::ValidationFailure::ReqInvalidHashAlgorithm
            }
            Self::UnsupportedCipherAlgorithm(_) => {
                rmrtd_proto::ValidationFailure::ReqUnsupportedCipherAlgorithm
            }
            Self::UnsupportedMappingType(_) => {
                rmrtd_proto::ValidationFailure::ReqUnsupportedMappingType
            }
            Self::ChipAuthenticationFailed(_) => {
                rmrtd_proto::ValidationFailure::ReqChipAuthenticationFailed
            }
            Self::InvalidDataPassed(_) => rmrtd_proto::ValidationFailure::ReqInvalidDataPassed,
            Self::UnsupportedRequest(_) => rmrtd_proto::ValidationFailure::ReqUnsupported,
            Self::DataGroupValidation { source, .. } => source.contract_reason(),
            Self::TrustStoreIo { .. } => rmrtd_proto::ValidationFailure::TrustStoreIo,
            Self::TrustStoreMissing { .. } => rmrtd_proto::ValidationFailure::TrustStoreMissing,
            Self::TrustStoreParse(_) => rmrtd_proto::ValidationFailure::TrustStoreParse,
            Self::TrustStoreEmpty => rmrtd_proto::ValidationFailure::TrustStoreEmpty,
            Self::TrustStoreCertificateParse { .. } => {
                rmrtd_proto::ValidationFailure::TrustStoreCertParse
            }
            Self::TruststoreIndexMissing { .. } => {
                rmrtd_proto::ValidationFailure::TruststoreIndexMissing
            }
            Self::TruststoreIndexParse { .. } => {
                rmrtd_proto::ValidationFailure::TruststoreIndexParse
            }
            Self::TruststoreArtifactMissing { .. } => {
                rmrtd_proto::ValidationFailure::TruststoreArtifactMissing
            }
            Self::TruststoreArtifactParse { .. } => {
                rmrtd_proto::ValidationFailure::TruststoreArtifactParse
            }
            Self::DscResolutionMissingSki => {
                rmrtd_proto::ValidationFailure::TruststoreDscResolutionMissingSki
            }
            Self::DscResolutionAkiSkiMismatch => {
                rmrtd_proto::ValidationFailure::TruststoreDscResolutionAkiSkiMismatch
            }
            Self::DscResolutionAmbiguousMatch => {
                rmrtd_proto::ValidationFailure::TruststoreDscResolutionAmbiguous
            }
            Self::DscResolutionNoMatch => {
                rmrtd_proto::ValidationFailure::TruststoreDscResolutionNoMatch
            }
            Self::CrlUnavailable { .. } => rmrtd_proto::ValidationFailure::TruststoreCrlUnavailable,
            Self::CrlStale { .. } => rmrtd_proto::ValidationFailure::TruststoreCrlStale,
            Self::CrlTimeInvalid { .. } => rmrtd_proto::ValidationFailure::TruststoreCrlTimeInvalid,
            Self::RevocationIndeterminate { .. } => {
                rmrtd_proto::ValidationFailure::TruststoreRevocationIndeterminate
            }
            Self::CmsParse(_) => rmrtd_proto::ValidationFailure::CmsParse,
            Self::CmsParseContext { .. } => rmrtd_proto::ValidationFailure::CmsParse,
            Self::CmsVerification(_) => rmrtd_proto::ValidationFailure::CmsVerification,
            Self::CmsVerificationContext { .. } => rmrtd_proto::ValidationFailure::CmsVerification,
            Self::CmsVerificationAlgorithmContext { .. } => {
                rmrtd_proto::ValidationFailure::CmsVerification
            }
            Self::LdsSecurityObjectParse(_) => {
                rmrtd_proto::ValidationFailure::LdsSecurityObjectParse
            }
            Self::UnsupportedSodDigestAlgorithm(_) => {
                rmrtd_proto::ValidationFailure::SodUnsupportedDigestAlgorithm
            }
            Self::SodMissingDataGroupHash(_) => {
                rmrtd_proto::ValidationFailure::SodMissingDataGroupHash
            }
            Self::SodDataGroupHashMismatch { .. } => {
                rmrtd_proto::ValidationFailure::SodDataGroupHashMismatch
            }
            Self::Dg15PublicKeyParse(_) => rmrtd_proto::ValidationFailure::Dg15PublicKeyParse,
            Self::ActiveAuthentication(_) => rmrtd_proto::ValidationFailure::ActiveAuthentication,
            Self::LdsSecurityObjectVersion(_) => {
                rmrtd_proto::ValidationFailure::LdsSecurityObjectVersion
            }
            Self::LdsSecurityObjectDuplicateDataGroup(_) => {
                rmrtd_proto::ValidationFailure::LdsSecurityObjectDuplicateDg
            }
            Self::ProtocolPrimitive(_) => rmrtd_proto::ValidationFailure::ProtocolPrimitive,
            Self::Padding(_) => rmrtd_proto::ValidationFailure::CryptoPadding,
            Self::Asn1Length(_) => rmrtd_proto::ValidationFailure::Asn1Length,
            Self::HashAlgorithmUnsupported(_) => {
                rmrtd_proto::ValidationFailure::HashAlgorithmUnsupported
            }
            Self::ChallengeGeneration(_) => rmrtd_proto::ValidationFailure::ChallengeGeneration,
            Self::ChallengeVerification(_) => rmrtd_proto::ValidationFailure::ChallengeVerification,
            Self::ChallengeExpired { .. } => rmrtd_proto::ValidationFailure::ChallengeExpired,
            Self::ChallengeReplay { .. } => rmrtd_proto::ValidationFailure::ChallengeReplay,
            Self::ChallengeSessionMismatch { .. } => {
                rmrtd_proto::ValidationFailure::ChallengeSessionMismatch
            }
            Self::X509Processing(_) => rmrtd_proto::ValidationFailure::X509Processing,
            Self::X509ProcessingContext { .. } => rmrtd_proto::ValidationFailure::X509Processing,
            Self::SecureMessaging(source) => source.contract_reason(),
        }
    }

    #[must_use]
    pub fn is_terminal_security_violation(&self) -> bool {
        match self {
            Self::ClaimsDigestMismatch
            | Self::FingerprintDigestMismatch
            | Self::SodDataGroupHashMismatch { .. } => true,
            Self::Validation(reason)
            | Self::ChallengeVerification(reason)
            | Self::ActiveAuthentication(reason)
            | Self::CmsVerification(reason)
            | Self::CmsVerificationContext { reason, .. }
            | Self::CmsVerificationAlgorithmContext { reason, .. } => {
                reason.is_terminal_security_violation()
            }
            Self::SignedSecurityObject(reason) => matches!(
                reason,
                crate::cms_error::CmsErrorReason::Signature
                    | crate::cms_error::CmsErrorReason::MessageDigest
                    | crate::cms_error::CmsErrorReason::DataGroupDigest
            ),
            Self::SecureMessaging(source) => matches!(
                source,
                SecureMessagingError::MacVerificationFailed
                    | SecureMessagingError::TerminalSecurityViolation
                    | SecureMessagingError::SequenceCounterOverflow
            ),
            _ => false,
        }
    }
}
