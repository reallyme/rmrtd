// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, case, kind, profile};
use rmrtd_core::models::iso39794_common::{
    BlockKind, ChoiceSelection, CommonBlockView, CommonCode, CommonData, CommonProfile,
    ReportedPadDecision, ScoreOrError,
};
#[test]
fn optional_date_components_preserve_absence_and_present_zero() -> TestResult {
    for id in ["date_year_only", "date_gap", "date_3_0"] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        let view = CommonBlockView::parse(BlockKind::DateTime, &raw, CommonProfile::Iso)?;
        let CommonData::DateTime(date) = view.data() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(date.month(), None);
        assert_eq!(date.hour(), if id == "date_3_0" { Some(0) } else { None });
        if id == "date_gap" {
            assert_eq!(date.day(), Some(31));
            assert_eq!(date.millisecond(), Some(0));
        }
    }
    Ok(())
}
#[test]
fn calendar_validation_includes_century_and_year_zero_rules() -> TestResult {
    for (id, ok) in [
        ("calendar_0_2_29", true),
        ("calendar_1900_2_29", false),
        ("calendar_2000_2_29", true),
        ("calendar_2023_2_29", false),
    ] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        assert_eq!(
            CommonBlockView::parse(BlockKind::DateTime, &raw, CommonProfile::Iso).is_ok(),
            ok
        );
    }
    Ok(())
}
#[test]
fn later_years_preserve_extensions_without_accepting_incompatible_generations() -> TestResult {
    let raw = bytes(&case("version_year_2026")?.input_hex)?;
    let view = CommonBlockView::parse(BlockKind::Version, &raw, CommonProfile::Iso)?;
    let CommonData::Version(v) = view.data() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(v.generation(), 3);
    assert_eq!(v.year(), 2026);
    let raw = bytes(&case("version_extensions_limit")?.input_hex)?;
    let view = CommonBlockView::parse(BlockKind::Version, &raw, CommonProfile::Iso)?;
    let CommonData::Version(v) = view.data() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(v.extensions().len(), 30);
    assert_eq!(v.extensions()[0].encoded(), [0x82, 1, b'x']);
    Ok(())
}
#[test]
fn score_error_and_algorithm_identifiers_are_distinct() -> TestResult {
    for (id, score) in [
        ("quality_0", true),
        ("quality_error_iso_0", false),
        ("quality_error_iso_1", false),
    ] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        let view = CommonBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
        let CommonData::Quality(v) = view.data() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(v.algorithm().organization(), 257);
        assert_eq!(v.algorithm().id(), 1);
        match v.value() {
            ScoreOrError::Score(n) => {
                assert!(score);
                assert_eq!(*n, 0);
            }
            ScoreOrError::Error(error) => {
                assert!(!score);
                assert_eq!(error.reported_code(), Some(CommonCode::FailureToAssess));
            }
        }
    }
    Ok(())
}
#[test]
fn general_choice_and_emrtd_fallback_encoding_are_separate_profiles() -> TestResult {
    for (id, selection) in [
        ("choice_decision_0_0", ChoiceSelection::Direct),
        ("choice_decision_emrtd_fallback", ChoiceSelection::Extension),
    ] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        let view = CommonBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
        let CommonData::Choice(c) = view.data() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(c.selection(), selection);
        assert_eq!(
            c.reported_code(),
            Some(CommonCode::Decision(ReportedPadDecision::NoAttack))
        );
    }
    Ok(())
}
#[test]
fn future_enum_extensions_preserve_the_required_known_fallback() -> TestResult {
    let row = case("choice_decision_fallback_future_enum")?;
    let raw = bytes(&row.input_hex)?;
    let view = CommonBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
    let CommonData::Choice(c) = view.data() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(c.extensions().len(), 1);
    assert_eq!(c.numeric_code(), Some(0));
    assert_eq!(c.selection(), ChoiceSelection::Extension);
    assert_eq!(c.extensions()[0].encoded(), [0x81, 1, 99]);
    Ok(())
}
#[test]
fn pad_absence_empty_lists_and_zero_risk_remain_different() -> TestResult {
    for id in ["pad_empty_iso", "pad_empty_presence", "pad_present_zero"] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        let view = CommonBlockView::parse(BlockKind::PadData, &raw, CommonProfile::Iso)?;
        let CommonData::PadData(p) = view.data() else {
            return Err(TestError::Fixture);
        };
        assert_eq!(
            p.risk_level(),
            if id == "pad_present_zero" {
                Some(0)
            } else {
                None
            }
        );
        if id == "pad_empty_presence" {
            assert_eq!(p.scores().map(<[_]>::len), Some(0));
            assert_eq!(p.challenges().map(<[_]>::len), Some(0));
            assert_eq!(p.parameter(), Some([].as_slice()));
        } else {
            assert!(p.scores().is_none());
            assert!(p.challenges().is_none());
            assert!(p.parameter().is_none());
        }
    }
    Ok(())
}
#[test]
fn complete_pad_is_only_received_metadata_and_retains_challenges() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iso39794_common/pad_emrtd.der");
    let view = CommonBlockView::parse(BlockKind::PadData, raw, CommonProfile::Emrtd)?;
    let CommonData::PadData(p) = view.data() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        p.decision().and_then(|v| v.reported_code()),
        Some(CommonCode::Decision(ReportedPadDecision::NoAttack))
    );
    assert_eq!(
        p.challenges().ok_or(TestError::Fixture)?[0],
        b"public synthetic challenge"
    );
    assert_eq!(p.scores().map(<[_]>::len), Some(1));
    assert_eq!(p.extended_data().map(<[_]>::len), Some(1));
    assert_eq!(p.capture_date_time().and_then(|v| v.hour()), Some(0));
    Ok(())
}

#[test]
fn closed_choice_alternatives_are_rejected_standalone_and_inside_pad() -> TestResult {
    use rmrtd_core::errors::CommonBiometricErrorReason as R;
    for id in ["choice_decision_future", "pad_unknown_decision"] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        assert_eq!(
            CommonBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?).err(),
            Some(R::Choice),
        );
    }
    Ok(())
}

#[test]
fn constructed_quality_and_pad_scores_keep_zero_and_failure_distinct() -> TestResult {
    use rmrtd_core::models::iso39794_common::CommonBlock;
    const REGISTRY: &[u8] = &[0xa0, 6, 0x80, 1, 1, 0x81, 1, 2];
    const ZERO: &[u8] = &[0xa1, 3, 0x80, 1, 0];
    const MAXIMUM: &[u8] = &[0xa1, 3, 0x80, 1, 100];
    const FAILURE: &[u8] = &[0xa1, 5, 0xa1, 3, 0x80, 1, 0];
    const FALLBACK_FAILURE: &[u8] = &[0xa1, 7, 0xa1, 5, 0xa1, 3, 0x80, 1, 0];
    // The ISO/IEC 39794 common ASN.1 ScoreOrError CHOICE distinguishes a
    // measured zero from failure to assess. ICAO TR 39794-5 4.1 requires
    // the extension fallback even for the currently assigned error code.
    for kind in [BlockKind::Quality, BlockKind::PadScore] {
        for (profile, encoded, score) in [
            (CommonProfile::Iso, ZERO, Some(0)),
            (CommonProfile::Iso, MAXIMUM, Some(100)),
            (CommonProfile::Iso, FAILURE, None),
            (CommonProfile::Iso, FALLBACK_FAILURE, None),
            (CommonProfile::Emrtd, ZERO, Some(0)),
            (CommonProfile::Emrtd, FALLBACK_FAILURE, None),
        ] {
            let owner = CommonBlock::new(kind, &[REGISTRY, encoded], profile)?;
            let view = owner.view()?;
            let value = match view.data() {
                CommonData::Quality(v) | CommonData::PadScore(v) => v.value(),
                _ => return Err(TestError::Fixture),
            };
            match value {
                ScoreOrError::Score(value) => assert_eq!(Some(*value), score),
                ScoreOrError::Error(error) => {
                    assert!(score.is_none());
                    assert_eq!(error.reported_code(), Some(CommonCode::FailureToAssess));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn score_construction_rejects_absence_out_of_range_and_unprofiled_errors() -> TestResult {
    use rmrtd_core::errors::CommonBiometricErrorReason as R;
    use rmrtd_core::models::iso39794_common::CommonBlock;
    const REGISTRY: &[u8] = &[0xa0, 6, 0x80, 1, 1, 0x81, 1, 2];
    for kind in [BlockKind::Quality, BlockKind::PadScore] {
        for (value, profile, reason) in [
            (&[0xa1, 3, 0x80, 1, 101][..], CommonProfile::Iso, R::Range),
            (&[0xa1, 3, 0x80, 1, 255][..], CommonProfile::Iso, R::Integer),
            (
                &[0xa1, 5, 0xa1, 3, 0x80, 1, 1][..],
                CommonProfile::Iso,
                R::EnumCode,
            ),
            (
                &[0xa1, 5, 0xa1, 3, 0x80, 1, 0][..],
                CommonProfile::Emrtd,
                R::Profile,
            ),
        ] {
            assert_eq!(
                CommonBlock::new(kind, &[REGISTRY, value], profile).err(),
                Some(reason)
            );
        }
        assert_eq!(
            CommonBlock::new(kind, &[REGISTRY], CommonProfile::Iso).err(),
            Some(R::MissingField)
        );
    }
    Ok(())
}
