// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError, TrustStorePath};
use crate::file_io::{FileReadErrorReason, MAX_TRUST_ARTIFACT_BYTES, read_file};
use crate::validator::truststore::dn::issuer_hash_from_crl_der;
use crate::{SensitiveBytes, errors::IssuerHashSha256};
use rmrtd_crypto::x509::X509CertificateSummary;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use x509_parser::prelude::parse_x509_certificate;

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CscaCertificate {
    pub der: Vec<u8>,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
    pub fingerprint_sha1: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub not_before: String,
    pub not_after: String,
    pub pem: String,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct CscaTrustStore {
    pub certificates: Vec<CscaCertificate>,
    crls_by_issuer: BTreeMap<IssuerHashSha256, Vec<SensitiveBytes>>,
    crl_bytes: usize,
}

pub const CSCA_MASTER_LIST_ENV_PATH: &str = "PASSPORT_CSCA_MASTER_LIST_PATH";

impl CscaTrustStore {
    pub fn load_from_pem_file(path: &Path) -> Result<Self, PassportValidationError> {
        let bytes = read_file(path, MAX_TRUST_ARTIFACT_BYTES).map_err(|err| match err {
            FileReadErrorReason::NotFound => PassportValidationError::TrustStoreMissing {
                path: TrustStorePath::from_path(path),
            },
            _ => PassportValidationError::TrustStoreIo {
                path: TrustStorePath::from_path(path),
                reason: if err == FileReadErrorReason::Size {
                    ErrorReason::SizeViolation
                } else {
                    ErrorReason::ExternalDependencyFailure
                },
            },
        })?;

        Self::load_from_pem_bytes(&bytes)
    }

    /// Load the verifier's configured absolute PEM bundle path.
    pub fn load_default_master_list() -> Result<Self, PassportValidationError> {
        Self::load_from_pem_file(&Self::resolve_default_master_list_path()?)
    }

    pub fn resolve_default_master_list_path() -> Result<PathBuf, PassportValidationError> {
        let configured = std::env::var_os(CSCA_MASTER_LIST_ENV_PATH);
        Self::resolve_master_list_path(configured.as_deref())
    }

    fn resolve_master_list_path(
        configured: Option<&OsStr>,
    ) -> Result<PathBuf, PassportValidationError> {
        let configured = configured.filter(|path| !path.is_empty()).ok_or(
            PassportValidationError::TrustStoreParse(ErrorReason::MissingData),
        )?;
        let path = Path::new(configured);
        // An environment-provided path must be independent of the process
        // working directory, including drive-relative paths on Windows.
        if !path.is_absolute() {
            return Err(PassportValidationError::TrustStoreParse(
                ErrorReason::PolicyViolation,
            ));
        }
        Ok(path.to_path_buf())
    }

    /// Replace the verifier-supplied direct CRLs. Each status is authenticated
    /// against the verified issuer key when requested at a specific time.
    pub fn with_der_crls<'a>(
        mut self,
        crls: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, PassportValidationError> {
        self.crls_by_issuer.clear();
        self.crl_bytes = 0;
        for der in crls {
            self.add_crl(der)?;
        }
        Ok(self)
    }

    fn add_crl(&mut self, der: &[u8]) -> Result<(), PassportValidationError> {
        use crate::sod::signed_data::MAX_CRLS;
        if der.len() > MAX_TRUST_ARTIFACT_BYTES {
            return Err(crate::errors::CmsErrorReason::Size.into());
        }
        let hash = issuer_hash_from_crl_der(der)?;
        let candidates = self.crls_by_issuer.entry(hash).or_default();
        if candidates
            .iter()
            .any(|candidate| candidate.as_slice() == der)
        {
            return Ok(());
        }
        if candidates.len() >= MAX_CRLS {
            return Err(crate::errors::CmsErrorReason::Size.into());
        }
        let total = self
            .crl_bytes
            .checked_add(der.len())
            .ok_or(crate::errors::CmsErrorReason::Arithmetic)?;
        if total > MAX_TRUST_ARTIFACT_BYTES {
            return Err(crate::errors::CmsErrorReason::Size.into());
        }
        candidates
            .try_reserve(1)
            .map_err(|_| crate::errors::CmsErrorReason::Allocation)?;
        candidates.push(crate::sod::signed_data::owned::copy(der)?);
        self.crl_bytes = total;
        Ok(())
    }

    pub(crate) fn crls_for_issuer(&self, hash: IssuerHashSha256) -> &[SensitiveBytes] {
        self.crls_by_issuer.get(&hash).map_or(&[], Vec::as_slice)
    }

    /// Decode a verifier-provisioned PEM bundle containing CSCA certificates
    /// and optional PEM-encoded X.509 CRLs.
    pub fn load_from_pem_bytes(bytes: &[u8]) -> Result<Self, PassportValidationError> {
        if bytes.len() > MAX_TRUST_ARTIFACT_BYTES {
            return Err(PassportValidationError::TrustStoreParse(
                ErrorReason::SizeViolation,
            ));
        }
        let parsed_blocks = pem::parse_many(bytes)
            .map_err(|_| PassportValidationError::TrustStoreParse(ErrorReason::ParseFailed))?;

        // Protect every decoded block before filtering: a misconfigured artifact
        // may contain a private key that must also be erased when ignored.
        let mut store = Self::default();
        let decoded: Vec<_> = parsed_blocks
            .into_iter()
            .map(|block| {
                let artifact = match block.tag() {
                    "CERTIFICATE" => Some(PemArtifact::Certificate),
                    "X509 CRL" | "CRL" => Some(PemArtifact::Crl),
                    _ => None,
                };
                (artifact, zeroize::Zeroizing::new(block.into_contents()))
            })
            .collect();

        for (artifact, mut cert_der) in decoded {
            match artifact {
                Some(PemArtifact::Certificate) => {}
                Some(PemArtifact::Crl) => {
                    store.add_crl(&cert_der)?;
                    continue;
                }
                None => continue,
            }
            let index = store.certificates.len();
            let (remaining, cert) = parse_x509_certificate(&cert_der).map_err(|err| {
                let _ = err;
                PassportValidationError::TrustStoreCertificateParse {
                    index,
                    reason: ErrorReason::CertificateInvalid,
                }
            })?;
            if !remaining.is_empty() {
                return Err(PassportValidationError::TrustStoreCertificateParse {
                    index,
                    reason: ErrorReason::StructuralViolation,
                });
            }
            let subject_dn = cert.subject().to_string();
            let issuer_dn = cert.issuer().to_string();
            let serial_hex = cert.raw_serial_as_string();
            let mut summary = X509CertificateSummary::from_der(&cert_der)?;

            store.certificates.push(CscaCertificate {
                der: std::mem::take(&mut *cert_der),
                subject_dn,
                issuer_dn,
                serial_hex,
                fingerprint_sha1: std::mem::take(&mut summary.fingerprint_sha1),
                signature_algorithm: std::mem::take(&mut summary.signature_algorithm),
                public_key_algorithm: std::mem::take(&mut summary.public_key_algorithm),
                not_before: std::mem::take(&mut summary.not_before),
                not_after: std::mem::take(&mut summary.not_after),
                pem: std::mem::take(&mut summary.pem),
            });
        }

        if store.is_empty() {
            return Err(PassportValidationError::TrustStoreEmpty);
        }
        Ok(store)
    }

    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }
}

impl zeroize::Zeroize for CscaTrustStore {
    fn zeroize(&mut self) {
        self.certificates.zeroize();
        self.crls_by_issuer.clear();
        self.crl_bytes.zeroize();
    }
}

impl Drop for CscaTrustStore {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}
impl zeroize::ZeroizeOnDrop for CscaTrustStore {}

enum PemArtifact {
    Certificate,
    Crl,
}

impl std::fmt::Debug for CscaCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CscaCertificate([REDACTED])")
    }
}

impl std::fmt::Debug for CscaTrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CscaTrustStore([REDACTED])")
    }
}

#[cfg(test)]
#[path = "tests/test_trust_store.rs"]
mod tests;
