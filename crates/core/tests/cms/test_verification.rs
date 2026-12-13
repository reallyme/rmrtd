// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{AT, CARD, ROOT, RSA, SI, mutate};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::security::card_security::CardSecurity;
use rmrtd_core::sod::signed_data::{
    CmsContentType, CmsDigest, CmsPolicy, CmsRevocationPolicy, CmsRevocationProvider,
    CmsRevocationStatus, CmsSignature, HostCmsCrypto, HostCmsTrust, RevocationUnavailable,
    SignedDataView,
};
const SIGNATURES: &[&[u8]] = &[
    include_bytes!("../../../../vectors/cms/sod_rsa_sha1.der"),
    include_bytes!("../../../../vectors/cms/sod_rsa_sha224.der"),
    include_bytes!("../../../../vectors/cms/sod_rsa_sha256.der"),
    include_bytes!("../../../../vectors/cms/sod_rsa_sha384.der"),
    include_bytes!("../../../../vectors/cms/sod_rsa_sha512.der"),
    include_bytes!("../../../../vectors/cms/sod_ec_sha1.der"),
    include_bytes!("../../../../vectors/cms/sod_ec_sha224.der"),
    include_bytes!("../../../../vectors/cms/sod_ec_sha256.der"),
    include_bytes!("../../../../vectors/cms/sod_ec_sha384.der"),
    include_bytes!("../../../../vectors/cms/sod_ec_sha512.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_sha1.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_sha224.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_sha256.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_sha384.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_sha512.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_salt0.der"),
    include_bytes!("../../../../vectors/cms/sod_pss_mgf384.der"),
    include_bytes!("../../../../vectors/cms/sod_ski.der"),
    include_bytes!("../../../../vectors/cms/card_security_ec.der"),
];
#[test]
fn independently_signed_algorithm_matrix_verifies() -> Result<(), Reason> {
    for raw in SIGNATURES {
        let view = SignedDataView::parse(raw)?;
        let verified =
            view.verify_signature(&HostCmsCrypto, CmsPolicy::allow_older_sod_profiles())?;
        assert_eq!(verified.content(), view.content());
        assert_eq!(verified.signer_certificate(), view.signer_certificate());
    }
    Ok(())
}
#[test]
fn signature_and_content_tampering_fail_separately() -> Result<(), Reason> {
    let raw = mutate(RSA, &[1, 0, 4, 0, 5], |n| n.value[0] ^= 1)?;
    assert_eq!(
        SignedDataView::parse(&raw)?
            .verify_signature(&HostCmsCrypto, CmsPolicy::default())
            .err(),
        Some(Reason::Signature)
    );
    let raw = mutate(RSA, &[1, 0, 2, 1, 0], |n| {
        if let Some(last) = n.value.last_mut() {
            *last ^= 1;
        }
    })?;
    assert_eq!(
        SignedDataView::parse(&raw)?
            .verify_signature(&HostCmsCrypto, CmsPolicy::default())
            .err(),
        Some(Reason::MessageDigest)
    );
    let raw = mutate(RSA, &[1, 0, 4, 0, 4], |n| {
        n.children.truncate(1);
        n.children[0].value = vec![42, 134, 72, 206, 61, 4, 3, 2];
    })?;
    assert_eq!(
        SignedDataView::parse(&raw)?
            .verify_signature(&HostCmsCrypto, CmsPolicy::default())
            .err(),
        Some(Reason::KeyAlgorithm)
    );
    Ok(())
}
#[test]
fn explicit_legacy_and_pss_policies_are_enforced() -> Result<(), Reason> {
    for raw in [SIGNATURES[0], SIGNATURES[10]] {
        assert_eq!(
            SignedDataView::parse(raw)?
                .verify_signature(&HostCmsCrypto, CmsPolicy::default())
                .err(),
            Some(Reason::AlgorithmPolicy)
        );
    }
    for raw in [SIGNATURES[15], SIGNATURES[16]] {
        assert_eq!(
            SignedDataView::parse(raw)?
                .verify_signature(&HostCmsCrypto, CmsPolicy::default())
                .err(),
            Some(Reason::AlgorithmPolicy)
        );
    }
    for raw in [
        include_bytes!("../../../../vectors/cms/sod_legacy.der").as_slice(),
        include_bytes!("../../../../vectors/cms/sod_sdu.der").as_slice(),
    ] {
        let view = SignedDataView::parse(raw)?;
        assert_eq!(
            view.verify_signature(&HostCmsCrypto, CmsPolicy::default())
                .err(),
            Some(Reason::ContentType)
        );
        view.verify_signature(&HostCmsCrypto, CmsPolicy::allow_older_sod_profiles())?;
    }
    assert_eq!(
        SignedDataView::parse(RSA)?
            .verify_signature(
                &HostCmsCrypto,
                CmsPolicy {
                    minimum_rsa_bits: 4096,
                    ..CmsPolicy::default()
                }
            )
            .err(),
        Some(Reason::AlgorithmPolicy)
    );
    Ok(())
}
struct FixedRevocation(CmsRevocationStatus);
impl CmsRevocationProvider for FixedRevocation {
    fn check(
        &self,
        certificate: &[u8],
        issuer: &[u8],
        at: i64,
    ) -> Result<CmsRevocationStatus, Reason> {
        assert_eq!(
            certificate,
            include_bytes!("../../../../vectors/cms/rsa_dsc.der")
        );
        assert_eq!(issuer, ROOT);
        assert_eq!(at, AT);
        Ok(self.0)
    }
}
#[test]
fn path_trust_and_revocation_have_distinct_outcomes() -> Result<(), Reason> {
    let view = SignedDataView::parse(RSA)?;
    let anchors = [ROOT];
    for (status, policy, expected) in [
        (
            CmsRevocationStatus::Good,
            CmsRevocationPolicy::RequireGood,
            None,
        ),
        (
            CmsRevocationStatus::Revoked,
            CmsRevocationPolicy::AllowUnknown,
            Some(Reason::Revoked),
        ),
        (
            CmsRevocationStatus::Unknown,
            CmsRevocationPolicy::RequireGood,
            Some(Reason::RevocationUnknown),
        ),
        (
            CmsRevocationStatus::Unknown,
            CmsRevocationPolicy::AllowUnknown,
            None,
        ),
    ] {
        let revocation = FixedRevocation(status);
        let trust = HostCmsTrust::new(&anchors, &revocation)?;
        let result = view.authenticate(&HostCmsCrypto, &trust, CmsPolicy::default(), policy, AT);
        assert_eq!(result.as_ref().err().copied(), expected);
        if let Ok(content) = result {
            assert_eq!(content.trust().revocation(), status);
            assert_eq!(content.content(), view.content());
            assert!(content.security_infos().is_err());
        }
    }
    Ok(())
}
#[test]
fn certificate_time_and_wrong_anchor_fail_after_valid_signature() -> Result<(), Reason> {
    let view = SignedDataView::parse(RSA)?;
    view.verify_signature(&HostCmsCrypto, CmsPolicy::default())?;
    let anchors = [ROOT];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    for time in [0, 2_100_000_000] {
        assert_eq!(
            view.authenticate(
                &HostCmsCrypto,
                &trust,
                CmsPolicy::default(),
                CmsRevocationPolicy::AllowUnknown,
                time
            )
            .err(),
            Some(Reason::Time)
        );
    }
    let anchors = [include_bytes!("../../../../vectors/cms/csca_unrelated.der").as_slice()];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    assert_eq!(
        view.authenticate(
            &HostCmsCrypto,
            &trust,
            CmsPolicy::default(),
            CmsRevocationPolicy::AllowUnknown,
            AT
        )
        .err(),
        Some(Reason::Trust)
    );
    Ok(())
}
#[test]
fn card_security_requires_authentication_for_protocol_metadata()
-> Result<(), rmrtd_core::security::card_security::CardSecurityError> {
    let card = CardSecurity::parse(CARD)?;
    assert_eq!(card.raw(), CARD);
    assert_eq!(card.encode_lds()?.as_slice(), CARD);
    assert_eq!(card.unverified_security_infos()?.entries().len(), 1);
    let anchors = [ROOT];
    let revocation = FixedRevocation(CmsRevocationStatus::Good);
    let trust = HostCmsTrust::new(&anchors, &revocation)?;
    let authenticated = card.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::RequireGood,
        AT,
    )?;
    assert_eq!(authenticated.security_infos()?.entries().len(), 1);
    assert_eq!(
        card.unverified_cms()?.content_type(),
        CmsContentType::CardSecurity
    );
    assert!(CardSecurity::parse(RSA).is_err());
    let tampered = mutate(CARD, &[1, 0, 4, 0, 5], |n| n.value[0] ^= 1)?;
    let card = CardSecurity::parse(&tampered)?;
    assert!(
        card.authenticate(
            &HostCmsCrypto,
            &trust,
            CmsPolicy::default(),
            CmsRevocationPolicy::RequireGood,
            AT
        )
        .is_err()
    );
    Ok(())
}
#[test]
fn signature_parameter_relationships_are_checked_before_verification() -> Result<(), Reason> {
    let mismatch = mutate(RSA, &[1, 0, 4, 0, 4, 0], |n| {
        n.value = vec![42, 134, 72, 134, 247, 13, 1, 1, 12]
    })?;
    assert_eq!(
        SignedDataView::parse(&mismatch).err(),
        Some(Reason::DigestMismatch)
    );
    let extra = mutate(RSA, &[1, 0, 4, 0, 4], |n| {
        n.children.push(n.children[1].clone())
    })?;
    assert_eq!(
        SignedDataView::parse(&extra).err(),
        Some(Reason::Parameters)
    );
    let pss = SIGNATURES[12];
    for edit in 0..5 {
        let raw = mutate(pss, &[1, 0, 4, 0, 4, 1], |n| match edit {
            0 => n.children.reverse(),
            1 => n.children.insert(0, n.children[0].clone()),
            2 => n.children[2].children[0].value = vec![255],
            3 => n.children.push(super::support::Node {
                tag: 0xA3,
                value: vec![2, 1, 2],
                children: Vec::new(),
            }),
            _ => {
                n.children[2].children[0].value = vec![20];
            }
        })?;
        let reason = SignedDataView::parse(&raw).err();
        assert!(matches!(reason, Some(Reason::PssParameters | Reason::Der)));
    }
    let raw = mutate(pss, &[1, 0, 4, 0, 4], |n| n.children.truncate(1))?;
    assert_eq!(
        SignedDataView::parse(&raw).err(),
        Some(Reason::PssParameters)
    );
    // Empty PSS parameters select SHA-1, MGF1(SHA-1), salt 20 (RFC 4055 3.1).
    let raw = [48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 10, 48, 0];
    assert!(
        matches!(CmsSignature::parse(&raw,CmsDigest::Sha1)?,CmsSignature::RsaPss(params) if params.salt_length==20 && params.mgf_hash==CmsDigest::Sha1)
    );
    assert!(
        mutate(RSA, SI, |n| n.children[4].children[0].value =
            vec![42, 3, 4])
        .is_ok()
    );
    Ok(())
}
