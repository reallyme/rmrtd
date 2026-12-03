// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::info::ChipAuthenticationInfo;
use crate::errors::ErrorReason;
use crate::security::infos::{Agreement, SecurityProtocol, SymmetricSuite};
use crate::security::protocol::resolve_protocol;
use crate::security::security_info::SecurityInfoError;

#[derive(Clone, Copy)]
pub(super) struct CaAlgorithms {
    pub(super) agreement: Agreement,
    pub(super) suite: SymmetricSuite,
}

impl CaAlgorithms {
    pub(super) fn parse(oid: &str) -> Result<Self, SecurityInfoError> {
        // ICAO Doc 9303-11 9.2.7 assigns CA branches independently of the
        // metadata version or deployment policy used to authorize them.
        if !ChipAuthenticationInfo::check_required_identifier(oid) {
            return Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput));
        }
        match resolve_protocol(oid)? {
            SecurityProtocol::ChipAuthentication { agreement, suite } => {
                Ok(Self { agreement, suite })
            }
            _ => Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput)),
        }
    }

    pub(super) fn name(self) -> String {
        let mut name = String::from("id-CA-");
        name.push_str(agreement_name(self.agreement));
        name.push('-');
        name.push_str(match self.suite {
            SymmetricSuite::Tdes => "3DES-CBC-CBC",
            SymmetricSuite::Aes128 => "AES-CBC-CMAC-128",
            SymmetricSuite::Aes192 => "AES-CBC-CMAC-192",
            SymmetricSuite::Aes256 => "AES-CBC-CMAC-256",
        });
        name
    }
}

pub(super) fn agreement_name(agreement: Agreement) -> &'static str {
    match agreement {
        Agreement::Dh => "DH",
        Agreement::Ecdh => "ECDH",
    }
}

impl ChipAuthenticationInfo {
    pub fn agreement(&self) -> Agreement {
        self.algorithms.agreement
    }

    pub fn symmetric_suite(&self) -> SymmetricSuite {
        self.algorithms.suite
    }

    pub fn to_key_agreement_algorithm(oid: &str) -> Result<String, SecurityInfoError> {
        Ok(agreement_name(CaAlgorithms::parse(oid)?.agreement).to_owned())
    }

    pub fn to_cipher_algorithm(oid: &str) -> Result<String, SecurityInfoError> {
        let name = match CaAlgorithms::parse(oid)?.suite {
            SymmetricSuite::Tdes => "DESede",
            SymmetricSuite::Aes128 | SymmetricSuite::Aes192 | SymmetricSuite::Aes256 => "AES",
        };
        Ok(name.to_owned())
    }

    pub fn to_key_length(oid: &str) -> Result<usize, SecurityInfoError> {
        Ok(usize::from(CaAlgorithms::parse(oid)?.suite.key_bits()))
    }

    pub fn to_digest_algorithm(oid: &str) -> Result<String, SecurityInfoError> {
        // ICAO Doc 9303-11 9.7.1.1–9.7.1.2 bind the KDF hash to the suite.
        let name = if CaAlgorithms::parse(oid)?.suite.sha256_kdf() {
            "SHA-256"
        } else {
            "SHA-1"
        };
        Ok(name.to_owned())
    }
}
