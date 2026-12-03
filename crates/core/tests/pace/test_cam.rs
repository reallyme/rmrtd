// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{Case, TestErrorReason, TestResult, bytes, case, finish, matrix};
use rmrtd_core::pace::PaceErrorReason;
use rmrtd_core::security::card_security::CardSecurity;
use rmrtd_core::sod::signed_data::{
    CmsPolicy, CmsRevocationPolicy, HostCmsCrypto, HostCmsTrust, RevocationUnavailable,
};
use serde::Deserialize;

const ROOT: &[u8] = include_bytes!("../../../../vectors/pace/cam_csca.der");
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    schema_version: u8,
    data_class: String,
    at_unix_seconds: i64,
    root_sha256: String,
    cases: Vec<SignedCase>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCase {
    id: String,
    pace_case_id: String,
    valid: bool,
    document_binding: String,
    cms: String,
}
fn corpus() -> Result<Corpus, TestErrorReason> {
    serde_json::from_str(include_str!(
        "../../../../vectors/pace/cam_signed_security.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)
}
fn pace_row(id: &str) -> Result<Case, TestErrorReason> {
    if id == "icao_i1" {
        case(id)
    } else {
        matrix()?
            .cases
            .into_iter()
            .find(|row| row.id == id)
            .ok_or(TestErrorReason::Fixture)
    }
}

#[test]
fn cam_requires_issuer_trust_exact_selected_domain_and_the_complete_point_equation() -> TestResult {
    use rmrtd_crypto::primitives::{DigestAlgorithm, digest_parts};
    let corpus = corpus()?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_issuer_evidence");
    assert_eq!(
        digest_parts(DigestAlgorithm::Sha256, &[ROOT])?.as_ref(),
        bytes(&corpus.root_sha256)?
    );
    assert_eq!(corpus.cases.len(), 73);
    let anchors = [ROOT];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let mut valid = 0_usize;
    for signed in corpus.cases {
        let row = pace_row(&signed.pace_case_id)?;
        let security = CardSecurity::parse(&bytes(&signed.cms)?)?;
        let authenticated = security.authenticate(
            &HostCmsCrypto,
            &trust,
            CmsPolicy::default(),
            CmsRevocationPolicy::AllowUnknown,
            corpus.at_unix_seconds,
        )?;
        let (_, pending, _) = finish(&row)?.into_parts()?;
        let pending = pending.ok_or(TestErrorReason::Fixture)?;
        let transcript = pending.transcript_binding().to_vec();
        let result = pending.verify(&authenticated);
        if signed.valid {
            let verified = result?;
            assert_eq!(verified.suite(), row.suite()?, "{}", signed.id);
            assert_eq!(verified.transcript_binding(), transcript, "{}", signed.id);
            assert_eq!(
                verified.document_binding(),
                bytes(&signed.document_binding)?,
                "{}",
                signed.id
            );
            valid = valid.checked_add(1).ok_or(TestErrorReason::Fixture)?;
        } else {
            assert_eq!(
                result.err(),
                Some(PaceErrorReason::ChipEvidence),
                "{}",
                signed.id
            );
        }
    }
    assert_eq!(valid, 66);
    Ok(())
}

#[test]
fn parsed_or_signature_valid_security_never_substitutes_for_a_trusted_issuer() -> TestResult {
    let corpus = corpus()?;
    let fixture = corpus.cases.first().ok_or(TestErrorReason::Fixture)?;
    let security = CardSecurity::parse(&bytes(&fixture.cms)?)?;
    security
        .unverified_cms()?
        .verify_signature(&HostCmsCrypto, CmsPolicy::default())?;
    let unrelated: &[u8] = include_bytes!("../../../../vectors/cms/csca_unrelated.der");
    let anchors = [unrelated];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    assert!(
        security
            .authenticate(
                &HostCmsCrypto,
                &trust,
                CmsPolicy::default(),
                CmsRevocationPolicy::AllowUnknown,
                corpus.at_unix_seconds
            )
            .is_err()
    );
    let anchors = [ROOT];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    assert!(
        security
            .authenticate(
                &HostCmsCrypto,
                &trust,
                CmsPolicy::default(),
                CmsRevocationPolicy::RequireGood,
                corpus.at_unix_seconds
            )
            .is_err()
    );
    Ok(())
}
