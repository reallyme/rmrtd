// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceCipherAlgorithm, PaceDigestAlgorithm, PaceInfo, PaceInfoError, PaceKeyAgreementAlgorithm,
    PaceMappingType,
};
use crate::errors::ErrorReason;
use crate::security::infos::{Agreement, Mapping, SecurityProtocol, SymmetricSuite};
use crate::security::protocol::resolve_protocol;

/// Public algorithm metadata only; this descriptor never contains received keys or evidence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct PaceAlgorithms {
    pub(super) agreement: Agreement,
    pub(super) mapping: Mapping,
    pub(super) suite: SymmetricSuite,
}

impl PaceAlgorithms {
    pub(super) fn parse(oid: &str) -> Result<Self, PaceInfoError> {
        // ICAO Doc 9303-11 9.2.3 assigns the protocol namespace. Check the
        // canonical spelling before encoding so aliases cannot broaden that set.
        if !PaceInfo::check_required_identifier(oid) {
            return Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput));
        }
        match resolve_protocol(oid).map_err(PaceInfoError::Validation)? {
            SecurityProtocol::Pace {
                agreement,
                mapping,
                suite,
            } => Ok(Self {
                agreement,
                mapping,
                suite,
            }),
            _ => Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput)),
        }
    }

    fn mapping_type(self) -> PaceMappingType {
        match self.mapping {
            Mapping::Generic => PaceMappingType::Gm,
            Mapping::Integrated => PaceMappingType::Im,
            Mapping::ChipAuthentication => PaceMappingType::Cam,
        }
    }

    fn agreement_algorithm(self) -> PaceKeyAgreementAlgorithm {
        match self.agreement {
            Agreement::Dh => PaceKeyAgreementAlgorithm::Dh,
            Agreement::Ecdh => PaceKeyAgreementAlgorithm::Ecdh,
        }
    }

    fn cipher_algorithm(self) -> PaceCipherAlgorithm {
        match self.suite {
            SymmetricSuite::Tdes => PaceCipherAlgorithm::DesEde,
            SymmetricSuite::Aes128 | SymmetricSuite::Aes192 | SymmetricSuite::Aes256 => {
                PaceCipherAlgorithm::Aes
            }
        }
    }

    fn digest_algorithm(self) -> PaceDigestAlgorithm {
        // ICAO Doc 9303-11 9.7.1.1–9.7.1.2 select SHA-1 for two-key DES/AES-128
        // and SHA-256 for AES-192/256; the registry owns that suite relationship.
        if self.suite.sha256_kdf() {
            PaceDigestAlgorithm::Sha256
        } else {
            PaceDigestAlgorithm::Sha1
        }
    }
}

impl PaceInfo {
    pub fn mapping_type(&self) -> Result<PaceMappingType, PaceInfoError> {
        Ok(self.algorithms.mapping_type())
    }

    pub fn key_agreement_algorithm(&self) -> Result<PaceKeyAgreementAlgorithm, PaceInfoError> {
        Ok(self.algorithms.agreement_algorithm())
    }

    pub fn cipher_algorithm(&self) -> Result<PaceCipherAlgorithm, PaceInfoError> {
        Ok(self.algorithms.cipher_algorithm())
    }

    pub fn digest_algorithm(&self) -> Result<PaceDigestAlgorithm, PaceInfoError> {
        Ok(self.algorithms.digest_algorithm())
    }

    pub fn key_length(&self) -> Result<usize, PaceInfoError> {
        Ok(usize::from(self.algorithms.suite.key_bits()))
    }

    pub fn to_mapping_type(oid: &str) -> Result<PaceMappingType, PaceInfoError> {
        Ok(PaceAlgorithms::parse(oid)?.mapping_type())
    }

    pub fn to_key_agreement_algorithm(
        oid: &str,
    ) -> Result<PaceKeyAgreementAlgorithm, PaceInfoError> {
        let algorithms = match PaceAlgorithms::parse(oid) {
            Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput)) => {
                return Err(PaceInfoError::UnsupportedAgreementAlgorithm(
                    ErrorReason::InvalidInput,
                ));
            }
            result => result?,
        };
        Ok(algorithms.agreement_algorithm())
    }

    pub fn to_cipher_algorithm(oid: &str) -> Result<PaceCipherAlgorithm, PaceInfoError> {
        Ok(PaceAlgorithms::parse(oid)?.cipher_algorithm())
    }

    pub fn to_digest_algorithm(oid: &str) -> Result<PaceDigestAlgorithm, PaceInfoError> {
        Ok(PaceAlgorithms::parse(oid)?.digest_algorithm())
    }

    pub fn to_key_length(oid: &str) -> Result<usize, PaceInfoError> {
        Ok(usize::from(PaceAlgorithms::parse(oid)?.suite.key_bits()))
    }
}
