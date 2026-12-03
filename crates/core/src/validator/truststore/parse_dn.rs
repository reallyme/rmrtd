// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, IssuerHashSha256, PassportValidationError};
use crate::validator::truststore::openssl_x509::{openssl_reason, x509_error};
use openssl::x509::{X509, X509Crl};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{parse_x509_certificate, parse_x509_crl};

pub fn issuer_hash_from_certificate_der(
    der: &[u8],
) -> Result<IssuerHashSha256, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreIssuerHashParseCertificate,
    )?;
    if let Ok(hash) = issuer_hash_from_certificate_der_native(der) {
        return Ok(hash);
    }
    issuer_hash_from_certificate_der_openssl(der)
}

fn issuer_hash_from_certificate_der_native(
    der: &[u8],
) -> Result<IssuerHashSha256, PassportValidationError> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreIssuerHashParseCertificate,
            reason: ErrorReason::CertificateInvalid,
        }
    })?;

    let digest = Sha256::digest(cert.issuer().as_raw());
    IssuerHashSha256::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreIssuerHashCertificate,
            reason,
        }
    })
}

pub fn issuer_hash_from_crl_der(der: &[u8]) -> Result<IssuerHashSha256, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreIssuerHashParseCrl,
    )?;
    if let Ok(hash) = issuer_hash_from_crl_der_native(der) {
        return Ok(hash);
    }
    issuer_hash_from_crl_der_openssl(der)
}

fn issuer_hash_from_crl_der_native(
    der: &[u8],
) -> Result<IssuerHashSha256, PassportValidationError> {
    let (_, crl) =
        parse_x509_crl(der).map_err(|_| PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreIssuerHashParseCrl,
            reason: ErrorReason::ParseFailed,
        })?;

    let digest = Sha256::digest(crl.tbs_cert_list.issuer.as_raw());
    IssuerHashSha256::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreIssuerHashCrl,
            reason,
        }
    })
}

fn issuer_hash_from_certificate_der_openssl(
    der: &[u8],
) -> Result<IssuerHashSha256, PassportValidationError> {
    let cert = X509::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreIssuerHashOpensslParseCertificate,
            openssl_reason(&error),
        )
    })?;
    let issuer_der = cert.issuer_name().to_der().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreIssuerHashOpensslCertificateIssuerDer,
            openssl_reason(&error),
        )
    })?;
    let digest = Sha256::digest(issuer_der.as_slice());
    IssuerHashSha256::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreIssuerHashOpensslCertificate,
            reason,
        }
    })
}

fn issuer_hash_from_crl_der_openssl(
    der: &[u8],
) -> Result<IssuerHashSha256, PassportValidationError> {
    let crl = X509Crl::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreIssuerHashOpensslParseCrl,
            openssl_reason(&error),
        )
    })?;
    let issuer_der = crl.issuer_name().to_der().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreIssuerHashOpensslCrlIssuerDer,
            openssl_reason(&error),
        )
    })?;
    let digest = Sha256::digest(issuer_der.as_slice());
    IssuerHashSha256::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreIssuerHashOpensslCrl,
            reason,
        }
    })
}
