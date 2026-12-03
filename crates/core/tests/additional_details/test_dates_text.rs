// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{envelope, one};
use rmrtd_core::dg::additional_details::{DateCompleteness, DateEncoding, DetailTag};
use rmrtd_core::dg::{dg11::validate_dg11, dg12::validate_dg12};
use rmrtd_core::errors::{DataGroupValidationError, DetailErrorReason};
use secrecy::ExposeSecret;
use zeroize::Zeroize;
#[test]
fn full_birth_dates_keep_unknown_components_without_inventing_calendar_values()
-> Result<(), DataGroupValidationError> {
    for (input, expected) in [
        (b"20000229", DateCompleteness::Complete),
        (b"00000000", DateCompleteness::Unknown),
        (b"19990000", DateCompleteness::Partial),
        (b"00000229", DateCompleteness::Partial),
        (b"19990200", DateCompleteness::Partial),
    ] {
        let parsed = validate_dg11(&one(0x6b, 0x5f2b, input)?)?;
        let date = parsed
            .details()
            .date(DetailTag::BirthDate)
            .ok_or(DetailErrorReason::InvalidDate)?;
        assert_eq!(date.completeness(), expected);
        assert_eq!(
            date.expose_calendar_date().is_some(),
            expected == DateCompleteness::Complete
        );
    }
    Ok(())
}
#[test]
fn date_width_digit_bcd_and_calendar_failures_have_typed_reasons()
-> Result<(), DataGroupValidationError> {
    for value in [
        b"19990229".as_slice(),
        b"20000230",
        b"20001301",
        b"20000132",
        b"2000-101",
        b"2000010",
        b"200001010",
        b"00000230",
        &[0x20, 0xfa, 0x01, 0x01],
    ] {
        assert_eq!(
            validate_dg11(&one(0x6b, 0x5f2b, value)?).err(),
            Some(DetailErrorReason::InvalidDate.into())
        );
    }
    for value in [
        b"00000000".as_slice(),
        b"20240001",
        b"20240100",
        b"20230229",
    ] {
        assert_eq!(
            validate_dg12(&one(0x6c, 0x5f26, value)?).err(),
            Some(DetailErrorReason::InvalidDate.into())
        );
    }
    Ok(())
}
#[test]
fn packed_birth_issue_and_timestamp_digits_have_explicit_provenance()
-> Result<(), DataGroupValidationError> {
    let parsed = validate_dg11(&one(0x6b, 0x5f2b, &[0x20, 0, 0x02, 0x29])?)?;
    let date = parsed
        .details()
        .date(DetailTag::BirthDate)
        .ok_or(DetailErrorReason::InvalidDate)?;
    assert_eq!(date.text().expose_secret(), "20000229");
    assert_eq!(date.encoding(), DateEncoding::PackedDecimal);
    let parsed = validate_dg12(&one(0x6c, 0x5f26, &[0x20, 0x24, 0x02, 0x29])?)?;
    assert_eq!(
        parsed
            .expose_secret_date_of_issue()
            .map(ExposeSecret::expose_secret),
        Some("20240229")
    );
    let parsed = validate_dg12(&one(
        0x6c,
        0x5f55,
        &[0x20, 0x24, 0x02, 0x29, 0x23, 0x59, 0x59],
    )?)?;
    let time = parsed
        .details()
        .personalization_time()
        .ok_or(DetailErrorReason::InvalidTimestamp)?;
    assert_eq!(time.text().expose_secret(), "20240229235959");
    assert_eq!(time.encoding(), DateEncoding::PackedDecimal);
    Ok(())
}
#[test]
fn personalization_timestamp_checks_date_hour_minute_second_and_exact_width()
-> Result<(), DataGroupValidationError> {
    for input in [b"20240229235959".as_slice(), b"20240101000000"] {
        validate_dg12(&one(0x6c, 0x5f55, input)?)?;
    }
    for input in [
        b"20230229235959".as_slice(),
        b"20240229245959",
        b"20240229236059",
        b"20240229235960",
        b"2024022923595",
        b"202402292359590",
        b"00000000000000",
        &[0x20, 0x24, 0x02, 0x29, 0x23, 0x59, 0xfa],
    ] {
        assert_eq!(
            validate_dg12(&one(0x6c, 0x5f55, input)?).err(),
            Some(DetailErrorReason::InvalidTimestamp.into())
        );
    }
    Ok(())
}
#[test]
fn utf8_is_strict_and_free_form_whitespace_and_list_empty_positions_are_preserved()
-> Result<(), DataGroupValidationError> {
    let parsed = validate_dg11(&one(0x6b, 0x5f42, "  Αθήνα<<東京< ".as_bytes())?)?;
    assert_eq!(
        parsed
            .expose_secret_address()
            .map(ExposeSecret::expose_secret),
        Some("  Αθήνα<<東京< ")
    );
    let list = parsed
        .expose_secret_address_list()
        .ok_or(DetailErrorReason::InvalidText)?;
    assert_eq!(
        list.iter()
            .map(ExposeSecret::expose_secret)
            .collect::<Vec<_>>(),
        ["  Αθήνα", "", "東京", " "]
    );
    for invalid in [
        &[0xff][..],
        &[0xc0, 0xaf],
        &[0xed, 0xa0, 0x80],
        &[0xe2, 0x82],
    ] {
        assert_eq!(
            validate_dg11(&one(0x6b, 0x5f10, invalid)?).err(),
            Some(DetailErrorReason::InvalidUtf8.into())
        );
    }
    assert_eq!(
        validate_dg12(&one(0x6c, 0x5f19, b"A\0B")?).err(),
        Some(DetailErrorReason::InvalidText.into())
    );
    Ok(())
}
#[test]
fn national_names_use_delimiters_without_mrz_padding_or_silent_transliteration()
-> Result<(), DataGroupValidationError> {
    for valid in ["ÁLVAREZ<<ÉVA", "合成<<测试", "DUPONT", "E\u{301}VA<<ALPHA"] {
        let parsed = validate_dg11(&one(0x6b, 0x5f0e, valid.as_bytes())?)?;
        assert_eq!(
            parsed
                .expose_secret_full_name()
                .map(ExposeSecret::expose_secret),
            Some(valid)
        );
    }
    for invalid in [
        "",
        "<SMITH",
        "SMITH<",
        "SMITH<<ALPHA<<BETA",
        "SMITH<<<ALPHA",
        "SMITH JOHN",
        "NAME1",
        "SMITH\nJOHN",
    ] {
        assert_eq!(
            validate_dg11(&one(0x6b, 0x5f0e, invalid.as_bytes())?).err(),
            Some(DetailErrorReason::InvalidName.into())
        );
    }
    Ok(())
}
#[test]
fn text_limits_measure_bytes_and_custody_has_its_own_bound() -> Result<(), DataGroupValidationError>
{
    for (tag, limit) in [(0x5f10, 99), (0x5f18, 999)] {
        validate_dg11(&one(0x6b, tag, &vec![b'A'; limit])?)?;
        let over = limit
            .checked_add(1)
            .ok_or(DetailErrorReason::ArithmeticOverflow)?;
        assert_eq!(
            validate_dg11(&one(0x6b, tag, &vec![b'A'; over])?).err(),
            Some(DetailErrorReason::TextTooLong.into())
        );
    }
    let exactly = "é".repeat(49) + "A";
    validate_dg12(&one(0x6c, 0x5f19, exactly.as_bytes())?)?;
    let over = "é".repeat(50);
    assert_eq!(
        validate_dg12(&one(0x6c, 0x5f19, over.as_bytes())?).err(),
        Some(DetailErrorReason::TextTooLong.into())
    );
    Ok(())
}
#[test]
fn conditional_presence_and_empty_strings_are_distinct() -> Result<(), DataGroupValidationError> {
    validate_dg11(&envelope(
        0x6b,
        &[0x5f13, 0x5f14, 0x5f15, 0x5f16],
        &[
            (0x5f13, vec![]),
            (0x5f14, vec![]),
            (0x5f15, vec![]),
            (0x5f16, vec![]),
        ],
    )?)?;
    Ok(())
}
#[test]
fn erased_partial_date_cannot_export_a_calendar_date() -> Result<(), DataGroupValidationError> {
    let parsed = validate_dg11(&one(0x6b, 0x5f2b, b"00000101")?)?;
    let mut date = parsed
        .details()
        .date(DetailTag::BirthDate)
        .ok_or(DetailErrorReason::InvalidDate)?
        .clone();
    assert!(date.expose_calendar_date().is_none());
    date.zeroize();
    assert_eq!(date.completeness(), DateCompleteness::Erased);
    assert!(date.expose_calendar_date().is_none());
    Ok(())
}
#[test]
fn telephone_policy_does_not_accept_arbitrary_letters() -> Result<(), DataGroupValidationError> {
    validate_dg11(&one(0x6b, 0x5f12, b"+1 (234)-567<890")?)?;
    assert_eq!(
        validate_dg11(&one(0x6b, 0x5f12, b"CALL ALPHA")?).err(),
        Some(DetailErrorReason::InvalidText.into())
    );
    Ok(())
}
