// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::sod::signed_data::{CmsPolicy, ProviderCmsCrypto, SignedDataView};
use rmrtd_crypto::primitives::SoftwareSignatureVerifier;
#[test]
fn portable_provider_verifies_real_synthetic_cms_signatures() -> Result<(), Reason> {
    let crypto = ProviderCmsCrypto::new(SoftwareSignatureVerifier);
    let cases: &[&[u8]] = &[
        include_bytes!("../../../vectors/cms/sod_rsa_sha1.der"),
        include_bytes!("../../../vectors/cms/sod_rsa_sha256.der"),
        include_bytes!("../../../vectors/cms/sod_rsa_sha384.der"),
        include_bytes!("../../../vectors/cms/sod_rsa_sha512.der"),
        include_bytes!("../../../vectors/cms/sod_pss_sha1.der"),
        include_bytes!("../../../vectors/cms/sod_pss_sha256.der"),
        include_bytes!("../../../vectors/cms/sod_pss_sha384.der"),
        include_bytes!("../../../vectors/cms/sod_pss_sha512.der"),
        include_bytes!("../../../vectors/cms/sod_pss_salt0.der"),
        include_bytes!("../../../vectors/cms/sod_pss_mgf384.der"),
        include_bytes!("../../../vectors/cms/sod_ec_sha256.der"),
    ];
    for raw in cases {
        let view = SignedDataView::parse(raw)?;
        assert_eq!(
            view.verify_signature(&crypto, CmsPolicy::allow_older_sod_profiles())?
                .content(),
            view.content()
        );
    }
    Ok(())
}
#[test]
fn portable_provider_preserves_policy_rejections_and_rejects_tampering() -> Result<(), Reason> {
    let crypto = ProviderCmsCrypto::new(SoftwareSignatureVerifier);
    let raw = include_bytes!("../../../vectors/cms/sod_rsa_sha256.der");
    let view = SignedDataView::parse(raw)?;
    let start = raw
        .windows(view.signature().len())
        .position(|bytes| bytes == view.signature())
        .ok_or(Reason::Signature)?;
    let mut tampered = raw.to_vec();
    *tampered.get_mut(start).ok_or(Reason::Signature)? ^= 1;
    assert_eq!(
        SignedDataView::parse(&tampered)?
            .verify_signature(&crypto, CmsPolicy::default())
            .err(),
        Some(Reason::Signature)
    );
    let sha1 = SignedDataView::parse(include_bytes!("../../../vectors/cms/sod_rsa_sha1.der"))?;
    assert_eq!(
        sha1.verify_signature(&crypto, CmsPolicy::default()).err(),
        Some(Reason::AlgorithmPolicy)
    );
    let sha224 = SignedDataView::parse(include_bytes!("../../../vectors/cms/sod_rsa_sha224.der"))?;
    assert_eq!(
        sha224.verify_signature(&crypto, CmsPolicy::default()).err(),
        Some(Reason::SignatureAlgorithm)
    );
    Ok(())
}
