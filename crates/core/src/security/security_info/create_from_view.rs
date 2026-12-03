// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    ActiveAuthenticationInfo, ChipAuthenticationInfo, ChipAuthenticationPublicKeyInfo, EfdirInfo,
    SecurityInfo, SecurityInfoError, TerminalAuthenticationInfo,
};
use crate::errors::{ErrorReason, SecurityInfoErrorReason as Reason, ValidationContext};
use crate::pace::{PaceDomainParameterInfo, PaceInfo};
use crate::security::infos::{SecurityInfoView, SecurityProtocol};
use openssl::pkey::PKey;

impl SecurityInfo {
    /// Materialize recognized metadata using the same DER rules as the portable parser.
    pub fn parse(der: &[u8]) -> Result<Option<Self>, SecurityInfoError> {
        Self::from_view(&SecurityInfoView::parse(der)?)
    }

    pub(in crate::security) fn from_view(
        view: &SecurityInfoView<'_>,
    ) -> Result<Option<Self>, SecurityInfoError> {
        let oid = || decode_oid(view.oid_value());
        // Host callers need typed provider objects. Consume the validated
        // fields directly so this conversion cannot reinterpret the envelope.
        let value = match view.protocol() {
            SecurityProtocol::ChipAuthenticationKey(_) => {
                let key = PKey::public_key_from_der(view.required())
                    .map_err(|_| SecurityInfoError::OpenSsl(ErrorReason::CryptoOperationFailed))?;
                Self::ChipAuthenticationPublicKeyInfo(ChipAuthenticationPublicKeyInfo::new(
                    oid()?,
                    key,
                    identifier(view, ValidationContext::Keyid)?,
                )?)
            }
            SecurityProtocol::ChipAuthentication { .. } => {
                Self::ChipAuthenticationInfo(ChipAuthenticationInfo::new(
                    oid()?,
                    version(view)?,
                    identifier(view, ValidationContext::Keyid)?,
                )?)
            }
            SecurityProtocol::Pace { .. } => Self::PaceInfo(
                PaceInfo::new(
                    oid()?,
                    version(view)?,
                    identifier(view, ValidationContext::Parameterid)?,
                )
                .map_err(|_| SecurityInfoError::InvalidData(ErrorReason::InvalidInput))?,
            ),
            SecurityProtocol::PaceDomain { .. } => Self::PaceDomainParameterInfo(
                PaceDomainParameterInfo::new(
                    oid()?,
                    view.required(),
                    identifier(view, ValidationContext::Parameterid)?,
                )
                .map_err(|error| SecurityInfoError::InvalidData(error.reason()))?,
            ),
            SecurityProtocol::ActiveAuthentication => {
                let algorithm = decode_oid(view.active_authentication_algorithm_oid()?)?;
                Self::ActiveAuthenticationInfo(ActiveAuthenticationInfo::new(
                    oid()?,
                    version(view)?,
                    Some(algorithm),
                )?)
            }
            SecurityProtocol::TerminalAuthentication => {
                let reference = view.file_reference()?;
                Self::TerminalAuthenticationInfo(TerminalAuthenticationInfo::new(
                    oid()?,
                    version(view)?,
                    reference.as_ref().map(|value| value.file_id()),
                    reference.as_ref().and_then(|value| value.short_file_id()),
                )?)
            }
            SecurityProtocol::Directory => {
                Self::EfdirInfo(EfdirInfo::new(view.required_contents())?)
            }
            SecurityProtocol::Unknown => return Ok(None),
        };
        Ok(Some(value))
    }
}

fn decode_oid(value: &[u8]) -> Result<String, SecurityInfoError> {
    rmrtd_crypto::protocol_primitives::decode_oid_value(value)
        .map_err(|_| SecurityInfoError::InvalidOid(ErrorReason::ParseFailed))
}

fn version(view: &SecurityInfoView<'_>) -> Result<i32, SecurityInfoError> {
    signed_value(
        view.version().ok_or(Reason::Version)?,
        ValidationContext::Version,
    )
}

fn identifier(
    view: &SecurityInfoView<'_>,
    field: ValidationContext,
) -> Result<Option<i32>, SecurityInfoError> {
    view.identifier()?
        .map(|value| signed_value(value, field))
        .transpose()
}

fn signed_value(value: u32, field: ValidationContext) -> Result<i32, SecurityInfoError> {
    i32::try_from(value).map_err(|_| SecurityInfoError::InvalidInteger {
        field,
        reason: ErrorReason::InvalidInput,
    })
}
