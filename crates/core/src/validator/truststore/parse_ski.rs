// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError, SkiBytes};
use crate::validator::truststore::openssl_x509::{openssl_reason, x509_error};
use openssl::x509::X509;
use sha1::{Digest, Sha1};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::parse_x509_certificate;

pub fn extract_ski_from_certificate_der(der: &[u8]) -> Result<SkiBytes, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreExtractSkiParseCertificate,
    )?;
    if let Ok(ski) = extract_ski_from_certificate_der_native(der) {
        return Ok(ski);
    }
    extract_ski_from_certificate_der_openssl(der)
}

fn extract_ski_from_certificate_der_native(
    der: &[u8],
) -> Result<SkiBytes, PassportValidationError> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreExtractSkiParseCertificate,
            reason: ErrorReason::CertificateInvalid,
        }
    })?;

    for extension in cert.extensions() {
        if let ParsedExtension::SubjectKeyIdentifier(key) = extension.parsed_extension() {
            return SkiBytes::from_slice(key.0).map_err(|reason| {
                PassportValidationError::X509ProcessingContext {
                    context:
                        crate::errors::ValidationContext::TruststoreExtractSkiSubjectKeyIdentifier,
                    reason,
                }
            });
        }
    }

    // Fallback per RFC 5280 common practice: SKI as SHA-1 over SubjectPublicKey BIT STRING.
    let digest = Sha1::digest(cert.public_key().subject_public_key.data.as_ref());
    SkiBytes::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreExtractSkiSubjectPublicKeyFallback,
            reason,
        }
    })
}

pub fn extract_aki_from_certificate_der(
    der: &[u8],
) -> Result<Option<SkiBytes>, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreExtractAkiParseCertificate,
    )?;
    if let Ok(aki) = extract_aki_from_certificate_der_native(der) {
        return Ok(aki);
    }
    extract_aki_from_certificate_der_openssl(der)
}

fn extract_aki_from_certificate_der_native(
    der: &[u8],
) -> Result<Option<SkiBytes>, PassportValidationError> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreExtractAkiParseCertificate,
            reason: ErrorReason::CertificateInvalid,
        }
    })?;

    for extension in cert.extensions() {
        if let ParsedExtension::AuthorityKeyIdentifier(authority) = extension.parsed_extension() {
            if let Some(key_identifier) = authority.key_identifier.as_ref() {
                let ski = SkiBytes::from_slice(key_identifier.0).map_err(|reason| {
                    PassportValidationError::X509ProcessingContext {
                        context: crate::errors::ValidationContext::TruststoreExtractAkiAuthorityKeyIdentifier,
                        reason,
                    }
                })?;
                return Ok(Some(ski));
            }
            return Ok(None);
        }
    }

    Ok(None)
}

fn extract_ski_from_certificate_der_openssl(
    der: &[u8],
) -> Result<SkiBytes, PassportValidationError> {
    let cert = X509::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreExtractSkiOpensslParseCertificate,
            openssl_reason(&error),
        )
    })?;
    if let Some(subject_key_id) = cert.subject_key_id() {
        return SkiBytes::from_slice(subject_key_id.as_slice()).map_err(|reason| {
            PassportValidationError::X509ProcessingContext {
                context: crate::errors::ValidationContext::TruststoreExtractSkiOpensslSubjectKeyIdentifier,
                reason,
            }
        });
    }

    let public_key = cert.public_key().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreExtractSkiOpensslPublicKeyExtract,
            openssl_reason(&error),
        )
    })?;
    let subject_public_key_info_der = public_key.public_key_to_der().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreExtractSkiOpensslPublicKeyDer,
            openssl_reason(&error),
        )
    })?;
    let digest = Sha1::digest(subject_public_key_info_der.as_slice());
    SkiBytes::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreExtractSkiOpensslSubjectPublicKeyFallback,
            reason,
        }
    })
}

fn extract_aki_from_certificate_der_openssl(
    der: &[u8],
) -> Result<Option<SkiBytes>, PassportValidationError> {
    let cert = X509::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreExtractAkiOpensslParseCertificate,
            openssl_reason(&error),
        )
    })?;
    let authority_key_id = cert.authority_key_id();
    if let Some(aki) = authority_key_id {
        let parsed = SkiBytes::from_slice(aki.as_slice()).map_err(|reason| {
            PassportValidationError::X509ProcessingContext {
                context: crate::errors::ValidationContext::TruststoreExtractAkiOpensslAuthorityKeyIdentifier,
                reason,
            }
        })?;
        return Ok(Some(parsed));
    }
    Ok(None)
}
