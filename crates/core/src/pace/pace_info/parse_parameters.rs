// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceAlgorithms, PaceInfo, PaceInfoError};
use crate::errors::{ErrorReason, SecurityInfoErrorReason as Reason};
use crate::security::infos::{Mapping, SecurityInfoView, SecurityProtocol, StandardDomain};

const PACE_VERSION: i32 = 2;
const EXPLICIT_PARAMETER_ID_MIN: u32 = 32;

impl PaceInfo {
    pub fn new(
        oid: String,
        version: i32,
        parameter_id: Option<i32>,
    ) -> Result<Self, PaceInfoError> {
        let algorithms = PaceAlgorithms::parse(&oid)?;
        // ICAO Doc 9303-11 9.2.1 fixes version 2 and requires a parameter
        // reference for CAM. Registry/use-policy checks remain separate.
        if version != PACE_VERSION {
            return Err(PaceInfoError::Validation(Reason::Version));
        }
        let identifier = parameter_id
            .map(|id| u32::try_from(id).map_err(|_| PaceInfoError::Validation(Reason::Identifier)))
            .transpose()?;
        if algorithms.mapping == Mapping::ChipAuthentication && identifier.is_none() {
            return Err(PaceInfoError::Validation(Reason::MissingParameter));
        }
        // ICAO Doc 9303-11 9.5.1 reserves IDs 0–31 for the standardized
        // registry, including RFU entries. Explicit references cannot reuse them.
        if let Some(id) = identifier.filter(|id| *id < EXPLICIT_PARAMETER_ID_MIN) {
            StandardDomain::from_id(id)
                .and_then(|domain| domain.check(algorithms.agreement, algorithms.mapping))
                .map_err(PaceInfoError::Validation)?;
        }
        Ok(Self {
            oid,
            version,
            parameter_id,
            algorithms,
        })
    }

    pub fn object_identifier(&self) -> &str {
        &self.oid
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub fn parameter_id(&self) -> Option<&i32> {
        self.parameter_id.as_ref()
    }

    pub fn parameter_id_i32(&self) -> Option<i32> {
        self.parameter_id
    }

    /// Resolve a standardized domain, retaining missing and explicit-reference failures.
    pub fn standard_domain(&self) -> Result<StandardDomain, PaceInfoError> {
        let id = self
            .parameter_id
            .ok_or(PaceInfoError::Validation(Reason::MissingParameter))?;
        let id = u32::try_from(id).map_err(|_| PaceInfoError::Validation(Reason::Identifier))?;
        StandardDomain::from_id(id).map_err(PaceInfoError::Validation)
    }

    pub fn parameter_spec(&self) -> Result<i32, PaceInfoError> {
        let id = self
            .parameter_id
            .ok_or(PaceInfoError::InvalidData(ErrorReason::MissingData))?;
        Self::get_parameter_spec(id)
    }

    pub fn create_from_der(encoded: &[u8]) -> Result<Self, PaceInfoError> {
        let view = SecurityInfoView::parse(encoded).map_err(PaceInfoError::Validation)?;
        if !matches!(view.protocol(), SecurityProtocol::Pace { .. }) {
            return Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput));
        }
        let oid = rmrtd_crypto::protocol_primitives::decode_oid_value(view.oid_value())
            .map_err(|_| PaceInfoError::InvalidData(ErrorReason::ParseFailed))?;
        let version = view
            .version()
            .ok_or(PaceInfoError::Validation(Reason::Version))?;
        let version =
            i32::try_from(version).map_err(|_| PaceInfoError::Validation(Reason::Version))?;
        let identifier = view
            .identifier()
            .map_err(PaceInfoError::Validation)?
            .map(|id| i32::try_from(id).map_err(|_| PaceInfoError::Validation(Reason::Identifier)))
            .transpose()?;
        Self::new(oid, version, identifier)
    }
}
