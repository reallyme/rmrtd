// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceInfo, PaceInfoError, PaceKeyAgreementAlgorithm};
use crate::errors::ErrorReason;
use openssl::{
    dh::Dh,
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::{PKey, Private},
};

impl PaceInfo {
    pub fn create_mapping_key(&self) -> Result<PKey<Private>, PaceInfoError> {
        match self.key_agreement_algorithm()? {
            PaceKeyAgreementAlgorithm::Dh => {
                let params = match self.parameter_spec()? {
                    0 => Dh::get_1024_160()?,
                    1 => Dh::get_2048_224()?,
                    2 => Dh::get_2048_256()?,
                    _ => {
                        return Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput));
                    }
                };
                let key = params.generate_key()?;
                PKey::from_dh(key).map_err(PaceInfoError::from)
            }
            PaceKeyAgreementAlgorithm::Ecdh => {
                let nid = Nid::from_raw(self.parameter_spec()?);
                let group = EcGroup::from_curve_name(nid).map_err(PaceInfoError::from)?;
                let ec_key = EcKey::generate(&group).map_err(PaceInfoError::from)?;
                PKey::from_ec_key(ec_key).map_err(PaceInfoError::from)
            }
        }
    }

    pub fn get_parameter_spec(std_domain_param: i32) -> Result<i32, PaceInfoError> {
        // These are provider handles, not wire identifiers. Keep this mapping in
        // the host adapter so an OpenSSL NID never becomes passport domain policy.
        match std_domain_param {
            Self::PARAM_ID_GFP_1024_160 => Ok(0),
            Self::PARAM_ID_GFP_2048_224 => Ok(1),
            Self::PARAM_ID_GFP_2048_256 => Ok(2),
            Self::PARAM_ID_ECP_NIST_P192_R1 => Ok(Nid::X9_62_PRIME192V1.as_raw()),
            Self::PARAM_ID_ECP_NIST_P224_R1 => Ok(Nid::SECP224R1.as_raw()),
            Self::PARAM_ID_ECP_NIST_P256_R1 => Ok(Nid::X9_62_PRIME256V1.as_raw()),
            Self::PARAM_ID_ECP_NIST_P384_R1 => Ok(Nid::SECP384R1.as_raw()),
            Self::PARAM_ID_ECP_NIST_P521_R1 => Ok(Nid::SECP521R1.as_raw()),
            Self::PARAM_ID_ECP_BRAINPOOL_P192_R1 => Ok(Nid::BRAINPOOL_P192R1.as_raw()),
            Self::PARAM_ID_ECP_BRAINPOOL_P224_R1 => Ok(Nid::BRAINPOOL_P224R1.as_raw()),
            Self::PARAM_ID_ECP_BRAINPOOL_P256_R1 => Ok(Nid::BRAINPOOL_P256R1.as_raw()),
            Self::PARAM_ID_ECP_BRAINPOOL_P320_R1 => Ok(Nid::BRAINPOOL_P320R1.as_raw()),
            Self::PARAM_ID_ECP_BRAINPOOL_P384_R1 => Ok(Nid::BRAINPOOL_P384R1.as_raw()),
            Self::PARAM_ID_ECP_BRAINPOOL_P512_R1 => Ok(Nid::BRAINPOOL_P512R1.as_raw()),
            _ => Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput)),
        }
    }
}
