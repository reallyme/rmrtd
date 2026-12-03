// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CmsErrorReason as Reason, CmsRevocationProvider, CmsTrustEvidence, CmsTrustProvider};
use rmrtd_crypto::x509_path::DocumentSignerTrust;
pub struct HostCmsTrust<'a> {
    path: DocumentSignerTrust<'a>,
    revocation: &'a dyn CmsRevocationProvider,
}
impl<'a> HostCmsTrust<'a> {
    pub fn new(
        anchors: &'a [&'a [u8]],
        revocation: &'a dyn CmsRevocationProvider,
    ) -> Result<Self, Reason> {
        Ok(Self {
            path: DocumentSignerTrust::new(anchors)?,
            revocation,
        })
    }
}
impl CmsTrustProvider for HostCmsTrust<'_> {
    fn validate_chain(
        &self,
        certificate: &[u8],
        embedded: &[&[u8]],
        at: i64,
    ) -> Result<CmsTrustEvidence, Reason> {
        let path = self.path.validate(certificate, embedded, at)?;
        let revocation = self.revocation.check(certificate, path.issuer(), at)?;
        Ok(CmsTrustEvidence::new(*path.anchor_sha256(), revocation))
    }
}
