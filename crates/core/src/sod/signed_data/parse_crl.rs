// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::crl_view::DirectCrlView;
use super::{
    CmsCryptoProvider, CmsErrorReason as Reason, CmsPolicy, CmsRevocationProvider,
    CmsRevocationStatus, HostCmsCrypto, MAX_CMS_CERTIFICATE_BYTES,
};
use crate::errors::CrlFreshness;
use crate::parsing::ber_tlv::{parse_tlv_children, parse_tlv_exact};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::parse_x509_certificate;
pub(crate) const MAX_CRLS: usize = 8;
const MAX_CRL_BYTES: usize = 64 * 1024;
/// Offline complete, direct CRLs supplied by the verifier. No fetching or
/// distribution-point/delta processing is implied by this narrow adapter.
pub struct HostCmsCrls<'a> {
    crls: &'a [&'a [u8]],
    max_age_seconds: u64,
    allow_missing_next_update: bool,
}
impl<'a> HostCmsCrls<'a> {
    pub fn new(crls: &'a [&'a [u8]], max_age_seconds: u64) -> Result<Self, Reason> {
        Self::with_freshness_policy(crls, max_age_seconds, false)
    }

    pub(crate) fn with_freshness_policy(
        crls: &'a [&'a [u8]],
        max_age_seconds: u64,
        allow_missing_next_update: bool,
    ) -> Result<Self, Reason> {
        if crls.len() > MAX_CRLS
            || crls.iter().any(|raw| raw.len() > MAX_CRL_BYTES)
            || max_age_seconds == 0
        {
            return Err(Reason::Size);
        }
        Ok(Self {
            crls,
            max_age_seconds,
            allow_missing_next_update,
        })
    }
}
#[derive(Clone, Copy)]
pub(crate) enum CrlCheck {
    Unavailable,
    OutOfDate(CrlFreshness),
    Current { revoked: bool },
}

impl CrlCheck {
    fn status(self) -> CmsRevocationStatus {
        match self {
            Self::Current { revoked: true } => CmsRevocationStatus::Revoked,
            Self::Current { revoked: false } => CmsRevocationStatus::Good,
            Self::Unavailable | Self::OutOfDate(_) => CmsRevocationStatus::Unknown,
        }
    }
}

impl CmsRevocationProvider for HostCmsCrls<'_> {
    fn check(
        &self,
        certificate: &[u8],
        issuer: &[u8],
        at: i64,
    ) -> Result<CmsRevocationStatus, Reason> {
        self.verify_status(certificate, issuer, at)
            .map(CrlCheck::status)
    }
}

impl HostCmsCrls<'_> {
    pub(crate) fn verify_status(
        &self,
        certificate: &[u8],
        issuer: &[u8],
        at: i64,
    ) -> Result<CrlCheck, Reason> {
        if certificate.len() > MAX_CMS_CERTIFICATE_BYTES || issuer.len() > MAX_CMS_CERTIFICATE_BYTES
        {
            return Err(Reason::Size);
        }
        let (remaining, signer) =
            parse_x509_certificate(certificate).map_err(|_| Reason::Certificate)?;
        if !remaining.is_empty() {
            return Err(Reason::Certificate);
        }
        let (remaining, issuer) =
            parse_x509_certificate(issuer).map_err(|_| Reason::Certificate)?;
        if !remaining.is_empty()
            || signer.issuer().as_raw() != issuer.subject().as_raw()
            || !issuer
                .key_usage()
                .map_err(|_| Reason::Certificate)?
                .is_some_and(|usage| usage.value.crl_sign())
        {
            return Err(Reason::Crl);
        }
        let mut ski = None;
        for extension in issuer.extensions() {
            if let ParsedExtension::SubjectKeyIdentifier(id) = extension.parsed_extension() {
                if ski.is_some() {
                    return Err(Reason::Certificate);
                }
                ski = Some(id.0);
            }
        }
        let issuer_name =
            parse_tlv_exact(issuer.subject().as_raw()).map_err(|_| Reason::Certificate)?;
        let mut selected: Option<DirectCrlView<'_>> = None;
        let mut future = false;
        for raw in self.crls {
            if !names_candidate_issuer(raw, issuer_name.value)? {
                continue;
            }
            let crl = DirectCrlView::parse(raw)?;
            if crl.issuer != issuer.subject().as_raw() || Some(crl.aki) != ski {
                continue;
            }
            HostCmsCrypto
                .verify(
                    issuer.as_raw(),
                    crl.algorithm,
                    crl.tbs,
                    crl.signature,
                    CmsPolicy::default(),
                )
                .map_err(|_| Reason::CrlSignature)?;
            if crl.this_update > at {
                future = true;
                continue;
            }
            if let Some(current) = &selected {
                if crl.this_update == current.this_update && crl.raw != current.raw {
                    return Err(Reason::Crl);
                }
                if crl.this_update <= current.this_update {
                    continue;
                }
            }
            selected = Some(crl);
        }
        let Some(crl) = selected else {
            return Ok(if future {
                CrlCheck::OutOfDate(CrlFreshness::ThisUpdateInFuture)
            } else {
                CrlCheck::Unavailable
            });
        };
        // RFC 5280 6.3.3 requires authenticated, current, applicable evidence before
        // assigning good status. The maximum CRL age is an additional local policy.
        let age = at
            .checked_sub(crl.this_update)
            .and_then(|age| u64::try_from(age).ok())
            .ok_or(Reason::Time)?;
        if age > self.max_age_seconds || crl.next_update.is_some_and(|next| at > next) {
            return Ok(CrlCheck::OutOfDate(CrlFreshness::Stale));
        }
        if crl.next_update.is_none() && !self.allow_missing_next_update {
            return Ok(CrlCheck::OutOfDate(CrlFreshness::NextUpdateMissing));
        }
        let serial =
            crate::validator::truststore::serial::der_serial_magnitude(signer.raw_serial())
                .map_err(|_| Reason::Certificate)?;
        Ok(CrlCheck::Current {
            revoked: crl
                .revoked
                .iter()
                .any(|entry| entry.serial == serial && entry.at <= at),
        })
    }
}

// This shallow check only excludes CRLs naming a different issuer. It keeps
// their revoked-entry collections outside the selected issuer's parser budget.
// Only the complete DER view and signature can establish applicability.
fn names_candidate_issuer(raw: &[u8], issuer_name: &[u8]) -> Result<bool, Reason> {
    const SEQUENCE: u32 = 0x30;
    const INTEGER: u32 = 0x02;

    let root = parse_tlv_exact(raw).map_err(|_| Reason::Crl)?;
    if root.tag != SEQUENCE {
        return Err(Reason::Crl);
    }
    let fields = parse_tlv_children(root.value).map_err(|_| Reason::Crl)?;
    let [tbs, _, _] = fields.as_slice() else {
        return Err(Reason::Crl);
    };
    if tbs.tag != SEQUENCE {
        return Err(Reason::Crl);
    }
    let tbs_fields = parse_tlv_children(tbs.value).map_err(|_| Reason::Crl)?;
    let issuer = match tbs_fields.as_slice() {
        [version, _, issuer, ..] if version.tag == INTEGER => issuer,
        [_, issuer, ..] => issuer,
        _ => return Err(Reason::Crl),
    };
    if issuer.tag != SEQUENCE {
        return Err(Reason::Crl);
    }
    Ok(issuer.value == issuer_name)
}
