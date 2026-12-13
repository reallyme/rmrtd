// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{AT, ROOT, RSA, mutate};
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::sod::signed_data::{
    CmsPolicy, CmsRevocationPolicy, CmsRevocationProvider, CmsRevocationStatus, HostCmsCrls,
    HostCmsCrypto, HostCmsTrust, SignedDataView,
};
const DSC: &[u8] = include_bytes!("../../../../vectors/cms/rsa_dsc.der");
const GOOD: &[u8] = include_bytes!("../../../../vectors/cms/crl_good.der");
const REVOKED: &[u8] = include_bytes!("../../../../vectors/cms/crl_revoked.der");
const NEWER: &[u8] = include_bytes!("../../../../vectors/cms/crl_newer.der");
#[test]
fn signed_current_direct_crls_produce_independent_revocation_evidence() -> Result<(), Reason> {
    for (raw, status) in [
        (GOOD, CmsRevocationStatus::Good),
        (REVOKED, CmsRevocationStatus::Revoked),
    ] {
        let evidence = [raw];
        let crls = HostCmsCrls::new(&evidence, 7200)?;
        assert_eq!(crls.check(DSC, ROOT, AT)?, status);
        let anchors = [ROOT];
        let trust = HostCmsTrust::new(&anchors, &crls)?;
        let view = SignedDataView::parse(RSA)?;
        view.verify_signature(&HostCmsCrypto, CmsPolicy::default())?;
        let result = view.authenticate(
            &HostCmsCrypto,
            &trust,
            CmsPolicy::default(),
            CmsRevocationPolicy::RequireGood,
            AT,
        );
        if status == CmsRevocationStatus::Good {
            assert_eq!(result?.trust().revocation(), status);
        } else {
            assert_eq!(result.err(), Some(Reason::Revoked));
        }
    }
    Ok(())
}
#[test]
fn missing_stale_future_and_outdated_crls_never_establish_good_status() -> Result<(), Reason> {
    for raw in [
        include_bytes!("../../../../vectors/cms/crl_stale.der").as_slice(),
        include_bytes!("../../../../vectors/cms/crl_future.der").as_slice(),
        include_bytes!("../../../../vectors/cms/crl_missing_next.der").as_slice(),
    ] {
        let evidence = [raw];
        let crls = HostCmsCrls::new(&evidence, 10_000)?;
        assert_eq!(crls.check(DSC, ROOT, AT)?, CmsRevocationStatus::Unknown);
    }
    assert_eq!(
        HostCmsCrls::new(&[], 7200)?.check(DSC, ROOT, AT)?,
        CmsRevocationStatus::Unknown
    );
    assert_eq!(
        HostCmsCrls::new(&[GOOD], 100)?.check(DSC, ROOT, AT)?,
        CmsRevocationStatus::Unknown
    );
    assert_eq!(
        HostCmsCrls::new(&[GOOD], 10_000)?.check(DSC, ROOT, AT + 3600)?,
        CmsRevocationStatus::Good
    );
    assert_eq!(
        HostCmsCrls::new(&[GOOD], 10_000)?.check(DSC, ROOT, AT + 3601)?,
        CmsRevocationStatus::Unknown
    );
    Ok(())
}
#[test]
fn latest_applicable_signed_crl_is_selected_and_equivocation_rejected() -> Result<(), Reason> {
    for evidence in [[REVOKED, NEWER], [NEWER, REVOKED]] {
        assert_eq!(
            HostCmsCrls::new(&evidence, 7200)?.check(DSC, ROOT, AT)?,
            CmsRevocationStatus::Good
        );
    }
    assert_eq!(
        HostCmsCrls::new(&[GOOD, REVOKED], 7200)?.check(DSC, ROOT, AT),
        Err(Reason::Crl)
    );
    assert_eq!(
        HostCmsCrls::new(&[GOOD, GOOD], 7200)?.check(DSC, ROOT, AT)?,
        CmsRevocationStatus::Good
    );
    Ok(())
}
#[test]
fn signature_failures_and_unsupported_crl_semantics_are_typed() -> Result<(), Reason> {
    let mut corrupt = GOOD.to_vec();
    if let Some(last) = corrupt.last_mut() {
        *last ^= 1;
    }
    assert_eq!(
        HostCmsCrls::new(&[&corrupt], 7200)?.check(DSC, ROOT, AT),
        Err(Reason::CrlSignature)
    );
    let delta = include_bytes!("../../../../vectors/cms/crl_delta.der");
    assert_eq!(
        HostCmsCrls::new(&[delta], 7200)?.check(DSC, ROOT, AT),
        Err(Reason::Crl)
    );
    let bad_time = mutate(GOOD, &[0, 3], |node| node.value[0] = b'X')?;
    assert_eq!(
        HostCmsCrls::new(&[&bad_time], 7200)?.check(DSC, ROOT, AT),
        Err(Reason::Crl)
    );
    for end in 0..GOOD.len() {
        assert!(
            HostCmsCrls::new(&[&GOOD[..end]], 7200)?
                .check(DSC, ROOT, AT)
                .is_err()
        );
    }
    assert!(matches!(
        HostCmsCrls::new(&[&[0; 65_537]], 7200),
        Err(Reason::Size)
    ));
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("failed to construct a synthetic CRL fixture")]
    CrlFixture,
    #[error(transparent)]
    Cms(#[from] Reason),
}

impl From<rcgen::Error> for TestError {
    fn from(_: rcgen::Error) -> Self {
        Self::CrlFixture
    }
}

#[test]
fn signed_crl_accepts_more_than_sixty_four_entries_and_checks_the_tail() -> Result<(), TestError> {
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa, Issuer,
        KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber, date_time_ymd,
    };

    let not_before = date_time_ymd(2026, 6, 30);
    let now = date_time_ymd(2026, 7, 3);
    let next_update = date_time_ymd(2026, 7, 4);
    let root_key = KeyPair::generate()?;
    let mut root = CertificateParams::new(vec!["synthetic-crl-issuer.invalid".into()])?;
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root.not_before = not_before;
    root.not_after = next_update;
    let root_cert = root.self_signed(&root_key)?;
    let issuer = Issuer::new(root, &root_key);
    let mut signer = CertificateParams::new(vec!["synthetic-crl-signer.invalid".into()])?;
    signer.serial_number = Some(SerialNumber::from(128));
    signer.not_before = not_before;
    signer.not_after = next_update;
    let signer = signer.signed_by(&KeyPair::generate()?, &issuer)?;
    for count in [127, 128, 1025] {
        let revoked_certs = (1..=count)
            .map(|number| RevokedCertParams {
                serial_number: SerialNumber::from(number),
                revocation_time: not_before,
                reason_code: None,
                invalidity_date: None,
            })
            .collect();
        let crl = CertificateRevocationListParams {
            this_update: now,
            next_update,
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)?;
        let evidence = [crl.der().as_ref()];
        let list = HostCmsCrls::new(&evidence, 7200)?;
        let expected = match count {
            127 => Ok(CmsRevocationStatus::Good),
            128 => Ok(CmsRevocationStatus::Revoked),
            _ => Err(Reason::Crl),
        };
        assert_eq!(
            list.check(signer.der(), root_cert.der(), now.unix_timestamp()),
            expected
        );
        if count == 1025 {
            let other_issuer_evidence = [crl.der().as_ref(), GOOD];
            assert_eq!(
                HostCmsCrls::new(&other_issuer_evidence, 7200)?.check(DSC, ROOT, AT)?,
                CmsRevocationStatus::Good
            );
        }
    }
    Ok(())
}
