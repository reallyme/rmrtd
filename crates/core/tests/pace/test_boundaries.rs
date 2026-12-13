// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{FixedRandom, TestResult, agreement, authentication, corpus, mapping, nonce};
use rmrtd_core::pace::PaceStage;

#[test]
fn every_truncated_published_response_fails_at_its_current_stage() -> TestResult {
    for row in corpus()?.cases {
        for (index, stage) in [
            PaceStage::Select,
            PaceStage::Nonce,
            PaceStage::Mapping,
            PaceStage::Agreement,
            PaceStage::Authentication,
        ]
        .into_iter()
        .enumerate()
        {
            let raw = row.response(index)?;
            for length in 0..raw.len() {
                let truncated = raw
                    .get(..length)
                    .ok_or(super::support::TestErrorReason::Fixture)?;
                let error = match stage {
                    PaceStage::Select => row.start()?.accept(truncated).err(),
                    PaceStage::Nonce => nonce(&row)?
                        .accept(truncated, &mut FixedRandom::new(&row)?)
                        .err(),
                    PaceStage::Mapping => {
                        let (state, mut rng) = mapping(&row)?;
                        state.accept(truncated, &mut rng).err()
                    }
                    PaceStage::Agreement => agreement(&row)?.accept(truncated).err(),
                    PaceStage::Authentication => authentication(&row)?.finish(truncated).err(),
                };
                assert_eq!(
                    error.map(|error| error.stage()),
                    Some(stage),
                    "{} stage {stage:?} prefix {length}",
                    row.id
                );
            }
        }
    }
    Ok(())
}

#[test]
fn diagnostic_output_never_contains_password_keys_or_session_evidence() -> TestResult {
    use rmrtd_core::pace::PaceKeySpec;
    let key = PaceKeySpec::create_can_key("123456")?;
    assert_eq!(
        format!("{key:?}"),
        "PaceKeySpec { key: \"[REDACTED]\", reference: Can }"
    );
    for row in corpus()?.cases {
        let session = super::support::finish(&row)?;
        assert_eq!(format!("{session:?}"), "PaceSession([REDACTED])");
        let error = row
            .start()?
            .accept(&[0x63, 0xc2])
            .err()
            .ok_or(super::support::TestErrorReason::Fixture)?;
        let diagnostic = format!("{error} {error:?}");
        assert!(!diagnostic.contains(&row.static_key));
        assert!(!diagnostic.contains(&row.encryption_key));
        assert!(!diagnostic.contains(&row.authentication_key));
    }
    Ok(())
}
