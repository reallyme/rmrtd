// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{CmsErrorReason, ErrorReason};
use crate::security::infos::SecurityInfosView;
use crate::sod::signed_data::{
    AuthenticatedContent, CmsContentType, CmsCryptoProvider, CmsPolicy, CmsRevocationPolicy,
    CmsTrustProvider, SignedData, SignedDataView,
};
use thiserror::Error;
#[derive(Debug, Error)]
pub enum CardSecurityError {
    #[error("invalid CardSecurity CMS: {0}")]
    Cms(#[from] CmsErrorReason),
    #[error("invalid CardSecurity structure: {0}")]
    InvalidStructure(ErrorReason),
    #[error("invalid CardSecurity data: {0}")]
    InvalidData(ErrorReason),
    #[error("invalid CardSecurity SecurityInfos: {0}")]
    InvalidSecurityInfo(ErrorReason),
}
/// Untrusted received evidence. Inspection never supplies protocol capabilities.
#[derive(Clone)]
pub struct CardSecurity {
    cms: SignedData,
}
impl CardSecurity {
    pub fn parse(raw: &[u8]) -> Result<Self, CardSecurityError> {
        let cms = SignedData::parse(raw)?;
        let view = cms.view()?;
        if view.content_type() != CmsContentType::CardSecurity {
            return Err(CmsErrorReason::ContentType.into());
        }
        SecurityInfosView::parse(view.content())
            .map_err(|_| CardSecurityError::InvalidSecurityInfo(ErrorReason::ParseFailed))?;
        Ok(Self { cms })
    }
    pub fn raw(&self) -> &[u8] {
        self.cms.raw()
    }
    pub fn unverified_cms(&self) -> Result<SignedDataView<'_>, CardSecurityError> {
        Ok(self.cms.view()?)
    }
    /// For inspection only; authenticate before applying protocol metadata.
    pub fn unverified_security_infos(&self) -> Result<SecurityInfosView<'_>, CardSecurityError> {
        SecurityInfosView::parse(self.cms.view()?.content())
            .map_err(|_| CardSecurityError::InvalidSecurityInfo(ErrorReason::ParseFailed))
    }
    pub fn authenticate(
        &self,
        crypto: &impl CmsCryptoProvider,
        trust: &impl CmsTrustProvider,
        policy: CmsPolicy,
        revocation: CmsRevocationPolicy,
        at_unix_seconds: i64,
    ) -> Result<AuthenticatedContent, CardSecurityError> {
        Ok(self
            .cms
            .view()?
            .authenticate(crypto, trust, policy, revocation, at_unix_seconds)?)
    }
}
impl crate::dg::encoding::LdsEncode for CardSecurity {
    type Error = CardSecurityError;
    fn encode_lds(&self) -> Result<crate::memory::SensitiveBytes, CardSecurityError> {
        Ok(self.cms.encode_lds()?)
    }
}
impl zeroize::ZeroizeOnDrop for CardSecurity {}
impl std::fmt::Debug for CardSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardSecurity([REDACTED])")
    }
}
