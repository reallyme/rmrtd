// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CmsErrorReason {
    #[error("invalid DER encoding")]
    Der,
    #[error("CMS evidence exceeds local byte budget")]
    Size,
    #[error("invalid CMS fields")]
    Structure,
    #[error("unsupported CMS version")]
    Version,
    #[error("unexpected content type")]
    ContentType,
    #[error("unsupported digest algorithm")]
    DigestAlgorithm,
    #[error("inconsistent digest algorithms")]
    DigestMismatch,
    #[error("unsupported signature algorithm")]
    SignatureAlgorithm,
    #[error("invalid algorithm parameters")]
    Parameters,
    #[error("invalid RSA-PSS parameters")]
    PssParameters,
    #[error("exactly one signer is required")]
    SignerCount,
    #[error("invalid signer identifier")]
    SignerIdentifier,
    #[error("invalid certificate set")]
    Certificates,
    #[error("invalid certificate")]
    Certificate,
    #[error("signer certificate not found")]
    MissingSigner,
    #[error("ambiguous signer certificate")]
    AmbiguousSigner,
    #[error("invalid signed attributes")]
    Attributes,
    #[error("duplicate attribute identity")]
    DuplicateAttribute,
    #[error("required signed attribute absent")]
    MissingAttribute,
    #[error("signed content type mismatch")]
    AttributeContentType,
    #[error("signed attributes are not canonically ordered")]
    AttributeOrder,
    #[error("message digest mismatch")]
    MessageDigest,
    #[error("invalid signature")]
    Signature,
    #[error("public key and algorithm disagree")]
    KeyAlgorithm,
    #[error("algorithm rejected by policy")]
    AlgorithmPolicy,
    #[error("certificate path is not trusted")]
    Trust,
    #[error("certificate validity time rejected")]
    Time,
    #[error("signing certificate is revoked")]
    Revoked,
    #[error("invalid or unsupported direct CRL")]
    Crl,
    #[error("CRL signature verification failed")]
    CrlSignature,
    #[error("revocation status is unavailable")]
    RevocationUnknown,
    #[error("invalid LDS security object")]
    LdsStructure,
    #[error("invalid LDS version information")]
    LdsVersion,
    #[error("invalid data group inventory")]
    Inventory,
    #[error("duplicate data group digest")]
    DuplicateDataGroup,
    #[error("invalid digest length")]
    DigestLength,
    #[error("data group digest mismatch")]
    DataGroupDigest,
    #[error("allocation failed")]
    Allocation,
    #[error("arithmetic overflow")]
    Arithmetic,
}
