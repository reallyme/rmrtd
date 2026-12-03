// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, SecurityInfoErrorReason};
use crate::pace::PaceInfo;
use crate::security::infos::{SecurityInfos, SecurityInfosView};
use crate::security::security_info::{SecurityInfo, SecurityInfoError};
use thiserror::Error;
#[derive(Debug, Error)]
pub enum CardAccessError {
    #[error("invalid CardAccess ASN.1: {0}")]
    InvalidAsn1(ErrorReason),
    #[error("invalid CardAccess SecurityInfo: {0}")]
    InvalidSecurityInfo(ErrorReason),
    #[error("invalid CardAccess metadata: {0}")]
    Validation(#[from] SecurityInfoErrorReason),
}
pub struct CardAccess {
    security_infos: Vec<SecurityInfo>,
    received: SecurityInfos,
}
impl CardAccess {
    /// Malformed recognized entries reject the file; unknown entries remain in
    /// the protected received set and its explicit borrowed-view API.
    pub fn parse(data: &[u8]) -> Result<Self, CardAccessError> {
        let view = SecurityInfosView::parse(data)?;
        let mut security_infos = Vec::new();
        security_infos
            .try_reserve_exact(view.entries().len())
            .map_err(|_| SecurityInfoErrorReason::Allocation)?;
        for entry in view.entries() {
            if let Some(info) = SecurityInfo::from_view(entry)? {
                security_infos.push(info);
            }
        }
        Ok(Self {
            security_infos,
            received: SecurityInfos::from_view(&view)?,
        })
    }
    pub fn security_infos(&self) -> &[SecurityInfo] {
        &self.security_infos
    }
    pub fn strict_view(&self) -> Result<SecurityInfosView<'_>, SecurityInfoErrorReason> {
        self.received.view()
    }
    pub fn received(&self) -> &SecurityInfos {
        &self.received
    }
    pub fn pace_info(&self) -> Option<&PaceInfo> {
        self.security_infos.iter().find_map(|info| match info {
            SecurityInfo::PaceInfo(info) => Some(info),
            _ => None,
        })
    }
}
impl From<SecurityInfoError> for CardAccessError {
    fn from(error: SecurityInfoError) -> Self {
        match error {
            SecurityInfoError::Validation(reason) => Self::Validation(reason),
            SecurityInfoError::OpenSsl(_) => Self::Validation(SecurityInfoErrorReason::Key),
            SecurityInfoError::InvalidInteger { .. } => {
                Self::Validation(SecurityInfoErrorReason::Identifier)
            }
            SecurityInfoError::InvalidOid(_) => Self::Validation(SecurityInfoErrorReason::Der),
            _ => Self::Validation(SecurityInfoErrorReason::Structure),
        }
    }
}
impl zeroize::ZeroizeOnDrop for CardAccess {}
impl std::fmt::Debug for CardAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardAccess([REDACTED])")
    }
}
