// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{TestErrorReason, TestResult, bytes, corpus, finish};
use rmrtd_core::SecureMessagingSession;

#[test]
fn five_published_worked_examples_match_complete_commands_tokens_and_keys() -> TestResult {
    let source = corpus()?;
    assert_eq!(source.schema_version, 1);
    assert_eq!(source.data_class, "public_standard_worked_examples");
    assert_eq!(
        source.source,
        "https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf"
    );
    assert_eq!(source.source_sha256.len(), 64);
    assert!(!source.apdu_construction.is_empty());
    assert_eq!(source.cases.len(), 5);
    for row in source.cases {
        assert!(!row.source_section.is_empty());
        let session = finish(&row)?;
        assert_eq!(session.encryption_key(), bytes(&row.encryption_key)?);
        assert_eq!(
            session.authentication_key(),
            bytes(&row.authentication_key)?
        );
        if row.id == "icao_h2" {
            assert_eq!(
                row.published_agreement_scalar.as_ref().map(String::len),
                Some(256)
            );
        }
        let current = session.authority_references().current();
        if row.id == "icao_g2" {
            assert_eq!(current, Some(b"DETESTCVCA00003".as_slice()));
        } else {
            assert!(current.is_none());
        }
        let (keys, cam, _) = session.into_parts()?;
        assert_eq!(cam.is_some(), row.static_chip_key_info.is_some());
        if let Some(evidence) = cam {
            assert_eq!(evidence.transcript_binding().len(), 32);
        }
        let channel = SecureMessagingSession::new(keys);
        assert_eq!(channel.expose_counter()?, &[0; 16]);
    }
    Ok(())
}

#[test]
fn unsupported_or_conflicting_parameter_selection_fails_before_io() -> TestResult {
    use rmrtd_core::pace::{PaceErrorReason, PacePolicy, PaceSuite};
    use rmrtd_core::security::infos::{SecurityInfoView, StandardDomain};
    let row = super::support::case("icao_g1")?;
    let oid = bytes(&row.oid)?;
    for id in [8, 9, 10, 11] {
        let domain = StandardDomain::from_id(id).map_err(|_| TestErrorReason::Fixture)?;
        assert_eq!(
            PaceSuite::new(&oid, domain, PacePolicy::AllowReducedStrength),
            Err(PaceErrorReason::Domain)
        );
    }
    let info = bytes("3012060a04007f0007020204020202010202010d")?;
    let info = SecurityInfoView::parse(&info).map_err(|_| TestErrorReason::Fixture)?;
    let other = StandardDomain::from_id(12).map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(
        PaceSuite::from_info(&info, Some(other), PacePolicy::AllowReducedStrength),
        Err(PaceErrorReason::Domain)
    );
    assert_eq!(
        PaceSuite::from_info(&info, None, PacePolicy::ModernOnly)?.domain(),
        row.suite()?.domain()
    );
    Ok(())
}

#[test]
fn independent_full_suite_matrix_matches_all_113_transcripts() -> TestResult {
    let corpus = super::support::matrix()?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_protocol_vectors");
    assert_eq!(corpus.cases.len(), 113);
    for row in corpus.cases {
        let session = finish(&row)?;
        assert_eq!(
            session.encryption_key(),
            bytes(&row.encryption_key)?,
            "{}",
            row.id
        );
        assert_eq!(
            session.authentication_key(),
            bytes(&row.authentication_key)?,
            "{}",
            row.id
        );
        let (keys, cam, _) = session.into_parts()?;
        assert_eq!(cam.is_some(), row.static_chip_key_info.is_some());
        let channel = SecureMessagingSession::new(keys);
        assert!(channel.expose_counter()?.iter().all(|byte| *byte == 0));
    }
    Ok(())
}
