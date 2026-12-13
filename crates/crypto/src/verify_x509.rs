// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Explicit native certificate-path adapter. It performs no I/O or revocation lookup.
#[path = "x509/verify_explicit_ec.rs"]
mod icao_verification;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509, X509StoreContext};
use rmrtd_types::SensitiveBytes;
use rmrtd_types::passport::CmsErrorReason as Reason;
use x509_parser::prelude::parse_x509_certificate;
const MAX_TRUST_ANCHORS: usize = 64;
const MAX_CMS_CERTIFICATE_BYTES: usize = 8192;
const MAX_CMS_CERTIFICATES: usize = 8;
const MAX_CMS_BYTES: usize = 65536;
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct VerifiedCertificatePath {
    anchor_sha256: [u8; 32],
    issuer: SensitiveBytes,
}
impl VerifiedCertificatePath {
    pub fn anchor_sha256(&self) -> &[u8; 32] {
        &self.anchor_sha256
    }
    pub fn issuer(&self) -> &[u8] {
        &self.issuer
    }
}
impl std::fmt::Debug for VerifiedCertificatePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedCertificatePath([REDACTED])")
    }
}
pub struct DocumentSignerTrust<'a> {
    anchors: &'a [&'a [u8]],
}
impl<'a> DocumentSignerTrust<'a> {
    pub fn new(anchors: &'a [&'a [u8]]) -> Result<Self, Reason> {
        if anchors.is_empty()
            || anchors.len() > MAX_TRUST_ANCHORS
            || anchors.iter().any(|a| a.len() > MAX_CMS_CERTIFICATE_BYTES)
        {
            return Err(Reason::Trust);
        }
        Ok(Self { anchors })
    }
    pub fn validate(
        &self,
        certificate: &[u8],
        embedded: &[&[u8]],
        at: i64,
    ) -> Result<VerifiedCertificatePath, Reason> {
        if embedded.len() > MAX_CMS_CERTIFICATES || certificate.len() > MAX_CMS_CERTIFICATE_BYTES {
            return Err(Reason::Size);
        }
        let total = embedded.iter().try_fold(0_usize, |total, raw| {
            if raw.len() > MAX_CMS_CERTIFICATE_BYTES {
                return Err(Reason::Size);
            }
            total.checked_add(raw.len()).ok_or(Reason::Arithmetic)
        })?;
        if total > MAX_CMS_BYTES {
            return Err(Reason::Size);
        }
        let (remainder, parsed) =
            parse_x509_certificate(certificate).map_err(|_| Reason::Certificate)?;
        if !remainder.is_empty() {
            return Err(Reason::Certificate);
        }
        let time = x509_parser::time::ASN1Time::from_timestamp(at).map_err(|_| Reason::Time)?;
        if !parsed.validity().is_valid_at(time) {
            return Err(Reason::Time);
        }
        if parsed.is_ca()
            || !parsed
                .key_usage()
                .map_err(|_| Reason::Certificate)?
                .is_some_and(|v| v.value.digital_signature())
        {
            return Err(Reason::Certificate);
        }
        let mut store = X509StoreBuilder::new().map_err(|_| Reason::Trust)?;
        let mut param = X509VerifyParam::new().map_err(|_| Reason::Trust)?;
        param.set_time(at);
        param.set_depth(8);
        param
            .set_flags(X509VerifyFlags::X509_STRICT)
            .map_err(|_| Reason::Trust)?;
        store.set_param(&param).map_err(|_| Reason::Trust)?;
        for anchor in self.anchors {
            let (remaining, parsed) = parse_x509_certificate(anchor).map_err(|_| Reason::Trust)?;
            // RFC 5280 6.1 path validation is anchored in an explicit CA;
            // certificate membership alone never grants document-signer trust.
            if !remaining.is_empty()
                || !parsed.is_ca()
                || !parsed
                    .key_usage()
                    .map_err(|_| Reason::Trust)?
                    .is_some_and(|usage| usage.value.key_cert_sign())
            {
                return Err(Reason::Trust);
            }
            let anchor = X509::from_der(anchor).map_err(|_| Reason::Trust)?;
            store.add_cert(anchor).map_err(|_| Reason::Trust)?;
        }
        let store = store.build();
        let signer = X509::from_der(certificate).map_err(|_| Reason::Certificate)?;
        let mut untrusted = Stack::new().map_err(|_| Reason::Allocation)?;
        for raw in embedded {
            if *raw != certificate {
                untrusted
                    .push(X509::from_der(raw).map_err(|_| Reason::Certificate)?)
                    .map_err(|_| Reason::Allocation)?;
            }
        }
        let mut context = X509StoreContext::new().map_err(|_| Reason::Trust)?;
        // OpenSSL releases the built chain when init's closure returns. Copy only
        // the issuer and anchor evidence while that validation context is live.
        let (anchor_sha256, mut issuer) = context
            .init(&store, &signer, &untrusted, |context| {
                icao_verification::allow_explicit_icao_ec(context);
                if !context.verify_cert()? {
                    return Ok(Err(Reason::Trust));
                }
                Ok(chain_evidence(context))
            })
            .map_err(|_| Reason::Trust)??;
        Ok(VerifiedCertificatePath {
            anchor_sha256,
            issuer: SensitiveBytes::from_vec(std::mem::take(&mut *issuer)),
        })
    }
}
fn chain_evidence(
    context: &openssl::x509::X509StoreContextRef,
) -> Result<([u8; 32], zeroize::Zeroizing<Vec<u8>>), Reason> {
    let chain = context.chain().ok_or(Reason::Trust)?;
    if chain.len() < 2 {
        return Err(Reason::Trust);
    }
    let issuer = zeroize::Zeroizing::new(
        chain
            .get(1)
            .ok_or(Reason::Trust)?
            .to_der()
            .map_err(|_| Reason::Trust)?,
    );
    let last = chain.len().checked_sub(1).ok_or(Reason::Trust)?;
    let digest = chain
        .get(last)
        .ok_or(Reason::Trust)?
        .digest(openssl::hash::MessageDigest::sha256())
        .map_err(|_| Reason::Trust)?;
    Ok((
        <[u8; 32]>::try_from(digest.as_ref()).map_err(|_| Reason::Trust)?,
        issuer,
    ))
}

#[cfg(test)]
#[path = "x509/tests/test_verify_x509.rs"]
mod tests;
