// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_types::passport::{ErrorReason, PassportValidationError};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use x509_parser::prelude::parse_x509_certificate;

fn x509_proc(
    context: rmrtd_types::passport::ValidationContext,
    reason: ErrorReason,
) -> PassportValidationError {
    PassportValidationError::X509ProcessingContext { context, reason }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CertificateItem {
    Fingerprint,
    IssuerName,
    SubjectName,
    SerialNumber,
    SignatureAlgorithm,
    PublicKeyAlgorithm,
    NotBefore,
    NotAfter,
}

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct X509CertificateSummary {
    pub fingerprint_sha1: String,
    pub issuer_name: String,
    pub subject_name: String,
    pub serial_number: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub not_before: String,
    pub not_after: String,
    pub pem: String,
}

impl X509CertificateSummary {
    pub fn from_der(cert_der: &[u8]) -> Result<Self, PassportValidationError> {
        let (remaining, cert) = parse_x509_certificate(cert_der).map_err(|_| {
            x509_proc(
                rmrtd_types::passport::ValidationContext::X509FromDerParseX509Certificate,
                ErrorReason::ParseFailed,
            )
        })?;

        if !remaining.is_empty() {
            return Err(x509_proc(
                rmrtd_types::passport::ValidationContext::X509FromDerParseX509Certificate,
                ErrorReason::StructuralViolation,
            ));
        }
        let fingerprint_sha1 = Sha1::digest(cert_der)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<String>>()
            .join(":");

        let issuer_name = cert.issuer().to_string();
        let subject_name = cert.subject().to_string();
        let serial_number = cert.raw_serial_as_string();
        let signature_algorithm = cert.signature_algorithm.algorithm.to_id_string();
        let public_key_algorithm = cert
            .tbs_certificate
            .subject_pki
            .algorithm
            .algorithm
            .to_id_string();
        let not_before = cert.validity().not_before.to_string();
        let not_after = cert.validity().not_after.to_string();

        let pem = pem::encode_config(
            &pem::Pem::new("CERTIFICATE", cert_der.to_vec()),
            pem::EncodeConfig::default(),
        );

        Ok(Self {
            fingerprint_sha1,
            issuer_name,
            subject_name,
            serial_number,
            signature_algorithm,
            public_key_algorithm,
            not_before,
            not_after,
            pem,
        })
    }

    pub fn from_pem(cert_pem: &[u8]) -> Result<Self, PassportValidationError> {
        let block = pem::parse(cert_pem).map_err(|_| {
            x509_proc(
                rmrtd_types::passport::ValidationContext::X509FromPemParsePem,
                ErrorReason::ParseFailed,
            )
        })?;
        let is_certificate = block.tag() == "CERTIFICATE";
        let contents = zeroize::Zeroizing::new(block.into_contents());
        if !is_certificate {
            return Err(x509_proc(
                rmrtd_types::passport::ValidationContext::X509FromPemPemTagCheck,
                ErrorReason::InvalidInput,
            ));
        }
        Self::from_der(&contents)
    }

    pub fn to_items_map(&self) -> BTreeMap<CertificateItem, String> {
        let mut out = BTreeMap::new();
        out.insert(CertificateItem::Fingerprint, self.fingerprint_sha1.clone());
        out.insert(CertificateItem::IssuerName, self.issuer_name.clone());
        out.insert(CertificateItem::SubjectName, self.subject_name.clone());
        out.insert(CertificateItem::SerialNumber, self.serial_number.clone());
        out.insert(
            CertificateItem::SignatureAlgorithm,
            self.signature_algorithm.clone(),
        );
        out.insert(
            CertificateItem::PublicKeyAlgorithm,
            self.public_key_algorithm.clone(),
        );
        out.insert(CertificateItem::NotBefore, self.not_before.clone());
        out.insert(CertificateItem::NotAfter, self.not_after.clone());
        out
    }
}

impl std::fmt::Debug for X509CertificateSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("X509CertificateSummary([REDACTED])")
    }
}

#[cfg(test)]
#[path = "tests/test_x509.rs"]
mod tests;
