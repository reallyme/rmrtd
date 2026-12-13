// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{
    ErrorReason, FingerprintSha256, IssuerHashSha256, PassportValidationError, SerialBytes,
    UnixTimeSeconds,
};
use crate::validator::truststore::dn::issuer_hash_from_crl_der;
use crate::validator::truststore::openssl_x509::{
    openssl_reason, unix_time_seconds_from_openssl_time, x509_error,
};
use crate::validator::truststore::serial::{serial_bytes_from_raw, serial_from_asn1_integer};
use openssl::x509::X509Crl;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use x509_parser::prelude::parse_x509_crl;

#[derive(Clone, PartialEq, Eq)]
pub struct CrlEntry {
    pub issuer_hash: IssuerHashSha256,
    pub fingerprint: FingerprintSha256,
    pub this_update: UnixTimeSeconds,
    pub next_update: Option<UnixTimeSeconds>,
    pub der: Vec<u8>,
}

#[derive(Default)]
pub struct CrlByIssuerIndex {
    pub by_issuer: BTreeMap<IssuerHashSha256, CrlEntry>,
}

#[derive(Default)]
pub struct RevokedSerialIndex {
    pub by_issuer: BTreeMap<IssuerHashSha256, BTreeSet<SerialBytes>>,
}

// Truststore CRL parsing is a server-side concern in this project. We keep
// native parsing first and fall back to OpenSSL only for compatibility gaps in
// real-world issuer CRL encodings.
pub fn crl_entry_from_der(der: &[u8]) -> Result<CrlEntry, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreCrlParseCrl,
    )?;
    if let Ok(entry) = crl_entry_from_der_native(der) {
        return Ok(entry);
    }
    crl_entry_from_der_openssl(der)
}

fn crl_entry_from_der_native(der: &[u8]) -> Result<CrlEntry, PassportValidationError> {
    let (_, crl) =
        parse_x509_crl(der).map_err(|_| PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreCrlParseCrl,
            reason: ErrorReason::ParseFailed,
        })?;

    let issuer_hash = issuer_hash_from_crl_der(der)?;
    let fp_digest = Sha256::digest(der);
    let fingerprint = FingerprintSha256::from_slice(fp_digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreCrlFingerprint,
            reason,
        }
    })?;

    let this_update = UnixTimeSeconds::new(crl.tbs_cert_list.this_update.timestamp());
    let next_update = crl
        .tbs_cert_list
        .next_update
        .map(|value| UnixTimeSeconds::new(value.timestamp()));

    Ok(CrlEntry {
        issuer_hash,
        fingerprint,
        this_update,
        next_update,
        der: der.to_vec(),
    })
}

pub fn revoked_serials_from_crl_der(
    der: &[u8],
) -> Result<BTreeSet<SerialBytes>, PassportValidationError> {
    super::framing::validate_der_artifact(
        der,
        crate::errors::ValidationContext::TruststoreCrlParseRevoked,
    )?;
    if let Ok(revoked) = revoked_serials_from_crl_der_native(der) {
        return Ok(revoked);
    }
    revoked_serials_from_crl_der_openssl(der)
}

fn revoked_serials_from_crl_der_native(
    der: &[u8],
) -> Result<BTreeSet<SerialBytes>, PassportValidationError> {
    let (_, crl) =
        parse_x509_crl(der).map_err(|_| PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreCrlParseRevoked,
            reason: ErrorReason::ParseFailed,
        })?;

    let mut revoked = BTreeSet::new();
    for entry in crl.iter_revoked_certificates() {
        let serial = serial_bytes_from_raw(entry.raw_serial())?;
        let _ = revoked.insert(serial);
    }
    Ok(revoked)
}

fn crl_entry_from_der_openssl(der: &[u8]) -> Result<CrlEntry, PassportValidationError> {
    let crl = X509Crl::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreCrlOpensslParseCrl,
            openssl_reason(&error),
        )
    })?;
    let issuer_hash = issuer_hash_from_openssl_crl(&crl)?;
    let this_update = unix_time_seconds_from_openssl_time(
        crl.last_update(),
        crate::errors::ValidationContext::TruststoreCrlOpensslThisUpdate,
    )?;
    let next_update = crl
        .next_update()
        .map(|time| {
            unix_time_seconds_from_openssl_time(
                time,
                crate::errors::ValidationContext::TruststoreCrlOpensslNextUpdate,
            )
        })
        .transpose()?;

    let fp_digest = Sha256::digest(der);
    let fingerprint = FingerprintSha256::from_slice(fp_digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreCrlOpensslFingerprint,
            reason,
        }
    })?;

    Ok(CrlEntry {
        issuer_hash,
        fingerprint,
        this_update,
        next_update,
        der: der.to_vec(),
    })
}

fn revoked_serials_from_crl_der_openssl(
    der: &[u8],
) -> Result<BTreeSet<SerialBytes>, PassportValidationError> {
    let crl = X509Crl::from_der(der).map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreCrlOpensslParseRevoked,
            openssl_reason(&error),
        )
    })?;
    let mut revoked = BTreeSet::new();
    if let Some(entries) = crl.get_revoked() {
        for entry in entries {
            let serial = serial_from_asn1_integer(
                entry.serial_number(),
                crate::errors::ValidationContext::TruststoreCrlOpensslRevokedSerialToBn,
            )?;
            let _ = revoked.insert(serial);
        }
    }
    Ok(revoked)
}

fn issuer_hash_from_openssl_crl(
    crl: &X509Crl,
) -> Result<IssuerHashSha256, PassportValidationError> {
    let issuer_name_der = crl.issuer_name().to_der().map_err(|error| {
        x509_error(
            crate::errors::ValidationContext::TruststoreCrlOpensslIssuerNameDer,
            openssl_reason(&error),
        )
    })?;
    let digest = Sha256::digest(issuer_name_der.as_slice());
    IssuerHashSha256::from_slice(digest.as_slice()).map_err(|reason| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreCrlOpensslIssuerHash,
            reason,
        }
    })
}

#[cfg(test)]
#[path = "tests/test_crl.rs"]
mod tests;
