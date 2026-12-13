// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{
    ErrorReason, FingerprintSha256, IssuerHashSha256, PassportValidationError, SerialBytes,
    SkiBytes, UnixTimeSeconds,
};
use crate::validator::truststore::dn::issuer_hash_from_certificate_der;
use crate::validator::truststore::openssl_x509::{
    openssl_reason, unix_time_seconds_from_openssl_time, x509_error,
};
use crate::validator::truststore::serial::{serial_bytes_from_raw, serial_from_asn1_integer};
use crate::validator::truststore::ski::extract_ski_from_certificate_der;
use openssl::x509::X509;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use x509_parser::prelude::parse_x509_certificate;

#[derive(Clone, PartialEq, Eq)]
pub struct DscEntry {
    pub ski: SkiBytes,
    pub fingerprint: FingerprintSha256,
    pub issuer_hash: IssuerHashSha256,
    pub serial: SerialBytes,
    pub der: Vec<u8>,
    pub not_before: UnixTimeSeconds,
    pub not_after: UnixTimeSeconds,
}

#[derive(Default)]
pub struct DscBySkiIndex {
    pub by_ski: BTreeMap<SkiBytes, DscEntry>,
}

// Validate the DER envelope before either decoder can supply index entries.
pub fn dsc_entry_from_der(der: &[u8]) -> Result<DscEntry, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreDscParseCertificate,
    )?;
    if let Ok(entry) = dsc_entry_from_der_native(der) {
        return Ok(entry);
    }
    dsc_entry_from_der_openssl(der)
}

fn dsc_entry_from_der_native(der: &[u8]) -> Result<DscEntry, PassportValidationError> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreDscParseCertificate,
            reason: ErrorReason::CertificateInvalid,
        }
    })?;

    let ski = extract_ski_from_certificate_der(der)?;
    let issuer_hash = issuer_hash_from_certificate_der(der)?;
    let serial = serial_bytes_from_raw(cert.raw_serial())?;

    let fp_digest = Sha256::digest(der);
    let fingerprint = FingerprintSha256::from_slice(fp_digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreDscFingerprint,
            reason,
        }
    })?;

    let not_before = UnixTimeSeconds::new(cert.validity().not_before.timestamp());
    let not_after = UnixTimeSeconds::new(cert.validity().not_after.timestamp());

    Ok(DscEntry {
        ski,
        fingerprint,
        issuer_hash,
        serial,
        der: der.to_vec(),
        not_before,
        not_after,
    })
}

fn dsc_entry_from_der_openssl(der: &[u8]) -> Result<DscEntry, PassportValidationError> {
    let cert = X509::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreDscOpensslParseCertificate,
            openssl_reason(&error),
        )
    })?;
    let ski = certificate_ski_from_openssl(&cert, der)?;
    let issuer_hash = issuer_hash_from_openssl_cert(&cert)?;
    let serial = certificate_serial_from_openssl(&cert)?;
    let not_before = unix_time_seconds_from_openssl_time(
        cert.not_before(),
        crate::errors::ValidationContext::TruststoreDscOpensslNotBefore,
    )?;
    let not_after = unix_time_seconds_from_openssl_time(
        cert.not_after(),
        crate::errors::ValidationContext::TruststoreDscOpensslNotAfter,
    )?;

    let fp_digest = Sha256::digest(der);
    let fingerprint = FingerprintSha256::from_slice(fp_digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreDscOpensslFingerprint,
            reason,
        }
    })?;

    Ok(DscEntry {
        ski,
        fingerprint,
        issuer_hash,
        serial,
        der: der.to_vec(),
        not_before,
        not_after,
    })
}

fn certificate_ski_from_openssl(
    cert: &X509,
    certificate_der: &[u8],
) -> Result<SkiBytes, PassportValidationError> {
    if let Some(subject_key_id) = cert.subject_key_id() {
        return SkiBytes::from_slice(subject_key_id.as_slice()).map_err(|reason| {
            PassportValidationError::X509ProcessingContext {
                context: crate::errors::ValidationContext::TruststoreDscOpensslSubjectKeyIdentifier,
                reason,
            }
        });
    }

    if let Ok((_, parsed_cert)) = parse_x509_certificate(certificate_der) {
        let digest = Sha1::digest(parsed_cert.public_key().subject_public_key.data.as_ref());
        if let Ok(ski) = SkiBytes::from_slice(digest.as_slice()) {
            return Ok(ski);
        }
    }

    let public_key = cert.public_key().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreDscOpensslPublicKeyExtract,
            openssl_reason(&error),
        )
    })?;
    let subject_public_key_info_der = public_key.public_key_to_der().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreDscOpensslPublicKeyDer,
            openssl_reason(&error),
        )
    })?;
    let digest = Sha1::digest(subject_public_key_info_der.as_slice());
    SkiBytes::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreDscOpensslSubjectPublicKeyFallback,
            reason,
        }
    })
}

fn issuer_hash_from_openssl_cert(cert: &X509) -> Result<IssuerHashSha256, PassportValidationError> {
    let issuer_name_der = cert.issuer_name().to_der().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreDscOpensslIssuerNameDer,
            openssl_reason(&error),
        )
    })?;
    let digest = Sha256::digest(issuer_name_der.as_slice());
    IssuerHashSha256::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreDscOpensslIssuerHash,
            reason,
        }
    })
}

fn certificate_serial_from_openssl(cert: &X509) -> Result<SerialBytes, PassportValidationError> {
    serial_from_asn1_integer(
        cert.serial_number(),
        crate::errors::ValidationContext::TruststoreDscOpensslSerialToBn,
    )
}

#[cfg(test)]
#[path = "tests/test_dsc.rs"]
mod tests;
