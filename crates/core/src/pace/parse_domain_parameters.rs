// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::ErrorReason;
use crate::memory::SensitiveBytes;
use crate::parsing::ber_tlv::{parse_tlv_children, parse_tlv_exact};
use thiserror::Error;

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct PaceDomainParameterInfo {
    oid: String,
    domain_parameter_der: SensitiveBytes,
    parameter_id: Option<i32>,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PaceDomainParameterInfoError {
    #[error("invalid domain parameter: {0}")]
    Validation(crate::errors::SecurityInfoErrorReason),
    #[error("invalid domain parameter data: {0}")]
    InvalidData(ErrorReason),
}

impl PaceDomainParameterInfoError {
    #[must_use]
    pub fn reason(&self) -> ErrorReason {
        match self {
            Self::InvalidData(reason) => *reason,
            Self::Validation(_) => ErrorReason::InvalidInput,
        }
    }
}

impl core::fmt::Debug for PaceDomainParameterInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PaceDomainParameterInfo([REDACTED])")
    }
}

impl PaceDomainParameterInfo {
    pub const ID_PRIME_FIELD: &'static str = "1.2.840.10045.1.1";
    pub const ID_DH_PUBLIC_NUMBER: &'static str = "1.2.840.10046.2.1";
    pub const ID_EC_PUBLIC_KEY: &'static str = "1.2.840.10045.2.1";

    pub fn check_required_identifier(oid: &str) -> bool {
        matches!(
            oid,
            "0.4.0.127.0.7.2.2.4.1"
                | "0.4.0.127.0.7.2.2.4.2"
                | "0.4.0.127.0.7.2.2.4.3"
                | "0.4.0.127.0.7.2.2.4.4"
                | "0.4.0.127.0.7.2.2.4.6"
        )
    }

    pub fn new(
        oid: String,
        domain_parameter_der: &[u8],
        parameter_id: Option<i32>,
    ) -> Result<Self, PaceDomainParameterInfoError> {
        if !Self::check_required_identifier(oid.as_str()) {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::InvalidInput,
            ));
        }
        if domain_parameter_der.is_empty() || domain_parameter_der.len() > 4096 {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::SizeViolation,
            ));
        }

        let agreement = if matches!(
            oid.as_str(),
            "0.4.0.127.0.7.2.2.4.1" | "0.4.0.127.0.7.2.2.4.3"
        ) {
            crate::security::infos::Agreement::Dh
        } else {
            crate::security::infos::Agreement::Ecdh
        };
        crate::security::infos::DomainParametersView::parse(domain_parameter_der, agreement)
            .map_err(PaceDomainParameterInfoError::Validation)?;
        if parameter_id.is_some_and(|id| id < 32) {
            return Err(PaceDomainParameterInfoError::Validation(
                crate::errors::SecurityInfoErrorReason::Parameter,
            ));
        }
        let domain_algorithm_oid =
            Self::domain_parameter_algorithm_oid_from_der(domain_parameter_der)?;
        if !Self::is_protocol_domain_algorithm_consistent(
            oid.as_str(),
            domain_algorithm_oid.as_str(),
        ) {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::StructuralViolation,
            ));
        }

        let mut protected = zeroize::Zeroizing::new(Vec::new());
        protected
            .try_reserve_exact(domain_parameter_der.len())
            .map_err(|_| {
                PaceDomainParameterInfoError::Validation(
                    crate::errors::SecurityInfoErrorReason::Allocation,
                )
            })?;
        protected.extend_from_slice(domain_parameter_der);
        Ok(Self {
            oid,
            domain_parameter_der: SensitiveBytes::from_vec(std::mem::take(&mut *protected)),
            parameter_id,
        })
    }

    pub fn object_identifier(&self) -> &str {
        self.oid.as_str()
    }

    pub fn protocol_oid_string(&self) -> String {
        match self.oid.as_str() {
            "0.4.0.127.0.7.2.2.4.1" => "id-PACE-DH-GM".to_string(),
            "0.4.0.127.0.7.2.2.4.2" => "id-PACE-ECDH-GM".to_string(),
            "0.4.0.127.0.7.2.2.4.3" => "id-PACE-DH-IM".to_string(),
            "0.4.0.127.0.7.2.2.4.4" => "id-PACE-ECDH-IM".to_string(),
            "0.4.0.127.0.7.2.2.4.6" => "id-PACE-ECDH-CAM".to_string(),
            _ => self.oid.clone(),
        }
    }

    pub fn parameter_id(&self) -> Option<&i32> {
        self.parameter_id.as_ref()
    }

    pub fn expose_secret_domain_parameter_der(&self) -> &SensitiveBytes {
        &self.domain_parameter_der
    }

    pub fn domain_parameter_algorithm_oid(&self) -> Result<String, PaceDomainParameterInfoError> {
        Self::domain_parameter_algorithm_oid_from_der(self.domain_parameter_der.expose_secret())
    }

    pub fn domain_parameter_parameters_der(
        &self,
    ) -> Result<Option<SensitiveBytes>, PaceDomainParameterInfoError> {
        let root = parse_tlv_exact(self.domain_parameter_der.expose_secret())
            .map_err(|_| PaceDomainParameterInfoError::InvalidData(ErrorReason::ParseFailed))?;
        if root.tag != 0x30 {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::StructuralViolation,
            ));
        }
        let children = parse_tlv_children(root.value)
            .map_err(|_| PaceDomainParameterInfoError::InvalidData(ErrorReason::ParseFailed))?;
        if children.len() < 2 {
            return Ok(None);
        }
        let der = rmrtd_crypto::encoding::encode_tlv(children[1].tag, children[1].value)
            .map_err(|_| PaceDomainParameterInfoError::InvalidData(ErrorReason::EncodeFailed))?;
        Ok(Some(SensitiveBytes::from_vec(der)))
    }

    pub fn is_ec_domain_parameter(&self) -> Result<bool, PaceDomainParameterInfoError> {
        Ok(self.domain_parameter_algorithm_oid()? == Self::ID_EC_PUBLIC_KEY)
    }

    pub fn is_dh_domain_parameter(&self) -> Result<bool, PaceDomainParameterInfoError> {
        Ok(self.domain_parameter_algorithm_oid()? == Self::ID_DH_PUBLIC_NUMBER)
    }

    fn domain_parameter_algorithm_oid_from_der(
        domain_parameter_der: &[u8],
    ) -> Result<String, PaceDomainParameterInfoError> {
        let root = parse_tlv_exact(domain_parameter_der)
            .map_err(|_| PaceDomainParameterInfoError::InvalidData(ErrorReason::ParseFailed))?;
        if root.tag != 0x30 {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::StructuralViolation,
            ));
        }
        let children = parse_tlv_children(root.value)
            .map_err(|_| PaceDomainParameterInfoError::InvalidData(ErrorReason::ParseFailed))?;
        if children.is_empty() {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::StructuralViolation,
            ));
        }
        let oid_tlv = children[0];
        if oid_tlv.tag != 0x06 {
            return Err(PaceDomainParameterInfoError::InvalidData(
                ErrorReason::StructuralViolation,
            ));
        }
        decode_oid_value(oid_tlv.value)
    }

    fn is_protocol_domain_algorithm_consistent(
        protocol_oid: &str,
        domain_algorithm_oid: &str,
    ) -> bool {
        let protocol_is_dh = matches!(
            protocol_oid,
            "0.4.0.127.0.7.2.2.4.1" | "0.4.0.127.0.7.2.2.4.3"
        );
        let protocol_is_ecdh = matches!(
            protocol_oid,
            "0.4.0.127.0.7.2.2.4.2" | "0.4.0.127.0.7.2.2.4.4" | "0.4.0.127.0.7.2.2.4.6"
        );

        let domain_is_dh = domain_algorithm_oid == Self::ID_DH_PUBLIC_NUMBER;
        let domain_is_ec = domain_algorithm_oid == Self::ID_EC_PUBLIC_KEY;

        (protocol_is_dh && domain_is_dh) || (protocol_is_ecdh && domain_is_ec)
    }
}

fn decode_oid_value(value: &[u8]) -> Result<String, PaceDomainParameterInfoError> {
    rmrtd_crypto::protocol_primitives::decode_oid_value(value)
        .map_err(|_| PaceDomainParameterInfoError::InvalidData(ErrorReason::ParseFailed))
}
