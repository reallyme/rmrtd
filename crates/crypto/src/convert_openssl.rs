// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::x509::X509CertificateSummary;
use rmrtd_types::passport::{ErrorReason, PassportValidationError};

use openssl::error::ErrorStack;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::PKey;
use openssl::stack::Stack;
use openssl::x509::X509;

fn openssl_reason(err: &ErrorStack) -> ErrorReason {
    err.errors()
        .first()
        .map(|entry| ErrorReason::CryptoFailure(entry.code()))
        .unwrap_or(ErrorReason::CryptoOperationFailed)
}

fn x509_proc(
    context: rmrtd_types::passport::ValidationContext,
    reason: ErrorReason,
) -> PassportValidationError {
    PassportValidationError::X509ProcessingContext { context, reason }
}

pub fn x509_der_to_pem(cert_der: &[u8]) -> Result<String, PassportValidationError> {
    let cert = X509::from_der(cert_der).map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::X509DerToPemParseDerCert,
            openssl_reason(&err),
        )
    })?;
    let pem = cert.to_pem().map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::X509DerToPemEncodePemCert,
            openssl_reason(&err),
        )
    })?;
    String::from_utf8(pem).map_err(|_| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::X509DerToPemPemUtf8,
            ErrorReason::DecodeFailed,
        )
    })
}

pub fn public_key_der_to_pem(spki_der: &[u8]) -> Result<String, PassportValidationError> {
    let key = PKey::public_key_from_der(spki_der).map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::PublicKeyDerToPemParseSpkiDer,
            openssl_reason(&err),
        )
    })?;
    let pem = key.public_key_to_pem().map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::PublicKeyDerToPemEncodePemKey,
            openssl_reason(&err),
        )
    })?;
    String::from_utf8(pem).map_err(|_| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::PublicKeyDerToPemPemUtf8,
            ErrorReason::DecodeFailed,
        )
    })
}

pub fn pkcs7_der_to_pem(pkcs7_der: &[u8]) -> Result<String, PassportValidationError> {
    let p7 = Pkcs7::from_der(pkcs7_der).map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::Pkcs7DerToPemParsePkcs7Der,
            openssl_reason(&err),
        )
    })?;
    let pem = p7.to_pem().map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::Pkcs7DerToPemEncodePemPkcs7,
            openssl_reason(&err),
        )
    })?;
    String::from_utf8(pem).map_err(|_| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::Pkcs7DerToPemPemUtf8,
            ErrorReason::DecodeFailed,
        )
    })
}

pub fn pkcs7_signer_cert_summaries(
    pkcs7_der: &[u8],
) -> Result<Vec<X509CertificateSummary>, PassportValidationError> {
    let signer_ders = pkcs7_signer_cert_ders(pkcs7_der)?;
    let mut summaries = Vec::with_capacity(signer_ders.len());
    for der in signer_ders {
        summaries.push(X509CertificateSummary::from_der(&der)?);
    }
    Ok(summaries)
}

pub fn pkcs7_signer_cert_ders(pkcs7_der: &[u8]) -> Result<Vec<Vec<u8>>, PassportValidationError> {
    let p7 = Pkcs7::from_der(pkcs7_der).map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::Pkcs7SignerCertSummariesParsePkcs7Der,
            openssl_reason(&err),
        )
    })?;
    let certs = Stack::new().map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::Pkcs7SignerCertSummariesAllocateCertStack,
            openssl_reason(&err),
        )
    })?;
    let signers = p7.signers(&certs, Pkcs7Flags::empty()).map_err(|err| {
        x509_proc(
            rmrtd_types::passport::ValidationContext::Pkcs7SignerCertSummariesExtractSignerCerts,
            openssl_reason(&err),
        )
    })?;

    let mut signer_ders = Vec::with_capacity(signers.len());
    for signer in signers {
        let der = signer.to_der().map_err(|err| {
            x509_proc(
                rmrtd_types::passport::ValidationContext::Pkcs7SignerCertSummariesSignerCertDerEncode,
                openssl_reason(&err),
            )
        })?;
        signer_ders.push(der);
    }
    Ok(signer_ders)
}
