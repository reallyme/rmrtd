// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::key::ResolvedCvcKey;
use super::{
    CvcCertificateView, CvcDate, CvcRights, CvcRole, CvcaFileView, MAX_TA_CHAIN_CERTIFICATES,
    TaCryptoProvider, TaErrorReason as R, TaPolicy,
};
use rmrtd_crypto::primitives::SecretBytes;

/// Configured institutional trust point. The caller must establish trust out of
/// band; a self-signature checks consistency and does not create issuer trust.
pub struct CvcTrustAnchor {
    certificate: SecretBytes,
    key: ResolvedCvcKey,
}
impl CvcTrustAnchor {
    pub fn from_trusted_certificate(
        raw: &[u8],
        policy: TaPolicy,
        provider: TaCryptoProvider,
    ) -> Result<Self, R> {
        let cert = CvcCertificateView::parse(raw)?;
        if cert.role() != CvcRole::Cvca || cert.authority().encoded() != cert.holder().encoded() {
            return Err(R::Role);
        }
        check_reference(&cert, policy)?;
        let key = cert.key().resolve(None, policy)?;
        key.verify(provider, cert.body(), cert.signature(), policy)?;
        Ok(Self {
            certificate: SecretBytes::from_slice(raw)?,
            key,
        })
    }
    /// An EF.CVCA reference selects an already trusted key; it never promotes an
    /// untrusted certificate or updates persistent chip state.
    pub fn is_advertised(&self, file: &CvcaFileView<'_>) -> Result<bool, R> {
        let cert = CvcCertificateView::parse(self.certificate.expose_secret())?;
        Ok(file.contains(cert.holder()))
    }
}
impl zeroize::ZeroizeOnDrop for CvcTrustAnchor {}

/// Terminal-side preflight with a trusted UTC date. It is deliberately separate
/// from the chip's autonomous clock/trust-point updates (ICAO 9303-11 7.1.4.3).
/// The certificates borrow exact caller-owned bytes until the exchange completes.
///
/// ```compile_fail
/// use rmrtd_core::terminal_authentication::ValidatedTaChain;
/// fn forge(bytes: &[u8]) -> ValidatedTaChain<'_> { bytes.into() }
/// ```
pub struct ValidatedTaChain<'a> {
    pub(super) certificates: Vec<CvcCertificateView<'a>>,
    pub(super) terminal_key: ResolvedCvcKey,
    pub(super) authority: SecretBytes,
    pub(super) rights: CvcRights,
    pub(super) policy: TaPolicy,
    pub(super) provider: TaCryptoProvider,
    validated_at: CvcDate,
    cvca_expiration: CvcDate,
}
impl<'a> ValidatedTaChain<'a> {
    pub fn validate(
        anchor: &CvcTrustAnchor,
        chain: &[&'a [u8]],
        today: CvcDate,
        policy: TaPolicy,
        provider: TaCryptoProvider,
    ) -> Result<Self, R> {
        if !(2..=MAX_TA_CHAIN_CERTIFICATES).contains(&chain.len()) {
            return Err(R::Chain);
        }
        let root = CvcCertificateView::parse(anchor.certificate.expose_secret())?;
        check_reference(&root, policy)?;
        if root.effective_date() > today {
            return Err(R::Validity);
        }
        anchor.key.algorithm.check(policy)?;
        anchor.key.check_provider(provider)?;
        let mut certificates: Vec<CvcCertificateView<'a>> = Vec::new();
        certificates
            .try_reserve_exact(chain.len())
            .map_err(|_| R::Allocation)?;
        let mut current = None;
        let mut domain = anchor.key.domain;
        let mut issuer_role = CvcRole::Cvca;
        let mut issuer_holder = root.holder().encoded();
        let mut issuer_expiration = root.expiration_date();
        let mut cvca_expiration = root.expiration_date();
        let mut rights = root.rights();
        for raw in chain {
            let cert = CvcCertificateView::parse(raw)?;
            check_reference(&cert, policy)?;
            if cert.authority().encoded() != issuer_holder {
                return Err(R::Chain);
            }
            if cert.holder().encoded() == root.holder().encoded()
                || certificates
                    .iter()
                    .any(|c| c.holder().encoded() == cert.holder().encoded())
            {
                return Err(R::Duplicate);
            }
            let allowed = matches!(
                (issuer_role, cert.role()),
                (
                    CvcRole::Cvca,
                    CvcRole::Cvca | CvcRole::DomesticDv | CvcRole::ForeignDv
                ) | (
                    CvcRole::DomesticDv | CvcRole::ForeignDv,
                    CvcRole::InspectionSystem
                )
            );
            if !allowed {
                return Err(R::Role);
            }
            // ICAO 9303-11 7.1.4.3.3/.4: expired CVCA keys remain usable
            // for link verification; expired links do not authorize DV import.
            if cert.effective_date() > today
                || (cert.role() != CvcRole::Cvca
                    && (cert.expiration_date() < today || issuer_expiration < today))
            {
                return Err(R::Validity);
            }
            let issuer = current.as_ref().unwrap_or(&anchor.key);
            // The issuer key's usage OID selects this signature algorithm.
            // The subject OID determines the subsequent operation, not this one.
            issuer.verify(provider, cert.body(), cert.signature(), policy)?;
            let key = cert.key().resolve(domain, policy)?;
            key.check_provider(provider)?;
            if cert.role() == CvcRole::Cvca {
                domain = key.domain;
                cvca_expiration = cert.expiration_date();
                if cert.effective_date()
                    <= certificates
                        .last()
                        .map_or(root.effective_date(), CvcCertificateView::effective_date)
                {
                    return Err(R::Validity);
                }
            }
            rights = rights.intersection(cert.rights());
            issuer_role = cert.role();
            issuer_holder = cert.holder().encoded();
            issuer_expiration = cert.expiration_date();
            current = Some(key);
            certificates.push(cert);
        }
        if issuer_role != CvcRole::InspectionSystem {
            return Err(R::Role);
        }
        Ok(Self {
            certificates,
            terminal_key: current.ok_or(R::Chain)?,
            authority: SecretBytes::from_slice(root.holder().encoded())?,
            rights,
            policy,
            provider,
            validated_at: today,
            cvca_expiration,
        })
    }
    pub fn effective_rights(&self) -> CvcRights {
        self.rights
    }
    pub fn terminal_algorithm(&self) -> super::TaAlgorithm {
        self.terminal_key.algorithm
    }
    pub fn terminal_reference(&self) -> Result<&[u8], R> {
        Ok(self.certificates.last().ok_or(R::Chain)?.holder().encoded())
    }
    pub(super) fn check_at(&self, today: CvcDate) -> Result<(), R> {
        if today < self.validated_at || today > self.cvca_expiration {
            return Err(R::Validity);
        }
        if self.certificates.iter().any(|c| {
            c.role() != CvcRole::Cvca && (c.effective_date() > today || c.expiration_date() < today)
        }) {
            return Err(R::Validity);
        }
        Ok(())
    }
}
fn check_reference(cert: &CvcCertificateView<'_>, policy: TaPolicy) -> Result<(), R> {
    // ICAO 9303-12 7.2.2.2 additionally binds the sequence prefix to the
    // certifying country's two-letter code; EAC A.7.1 permits numeric sequences.
    if policy == TaPolicy::Icao
        && cert.holder().sequence().get(..2) != Some(cert.authority().country())
    {
        return Err(R::Reference);
    }
    Ok(())
}
impl zeroize::ZeroizeOnDrop for ValidatedTaChain<'_> {}
