// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{LAYOUTS, Wire};
use rmrtd_core::dg::mrz_info::{
    DateResolution, DateWindow, ExpiryStatus, MrzDate, MrzDatePolicy, MrzDateRole, parse_mrz,
};
use rmrtd_core::errors::{DataGroupValidationError, MrzErrorReason};
use time::{Date, Month};
use zeroize::Zeroize;
fn date(year: i32, month: u8, day: u8) -> Result<Date, MrzErrorReason> {
    let month = Month::try_from(month).map_err(|_| MrzErrorReason::InvalidPolicy)?;
    Date::from_calendar_date(year, month, day).map_err(|_| MrzErrorReason::InvalidPolicy)
}
fn window(first: i32, last: i32) -> Result<DateWindow, MrzErrorReason> {
    DateWindow::new(date(first, 1, 1)?, date(last, 12, 31)?)
}
#[test]
fn date_syntax_and_calendar_feasibility() -> Result<(), MrzErrorReason> {
    for valid in [
        b"900101", b"000229", b"<<<<<<", b"90<<01", b"<<0229", b"<002<9",
    ] {
        MrzDate::parse(valid, MrzDateRole::Birth)?;
    }
    for invalid in [
        b"900230".as_slice(),
        b"990229",
        b"901301",
        b"900100",
        b"901132",
        b"90A101",
        b"90010",
        b"9001010",
        b"<<0230",
    ] {
        assert_eq!(
            MrzDate::parse(invalid, MrzDateRole::Birth).err(),
            Some(MrzErrorReason::InvalidDate)
        );
    }
    assert_eq!(
        MrzDate::parse(b"<<<<<<", MrzDateRole::Expiry).err(),
        Some(MrzErrorReason::InvalidDate)
    );
    Ok(())
}
#[test]
fn resolution_never_guesses_a_century_or_unknown_digit() -> Result<(), MrzErrorReason> {
    let birth = MrzDate::parse(b"900101", MrzDateRole::Birth)?;
    assert!(matches!(
        birth.resolve(window(1890, 1990)?),
        DateResolution::Ambiguous
    ));
    assert!(matches!(
        birth.resolve(window(2000, 2020)?),
        DateResolution::OutOfWindow
    ));
    let actual = match birth.resolve(window(1900, 1990)?) {
        DateResolution::Unique(ref value) => value.expose_date(),
        _ => None,
    };
    assert_eq!(actual, Some(date(1990, 1, 1)?));
    assert!(matches!(
        MrzDate::parse(b"<<<<<<", MrzDateRole::Birth)?.resolve(window(1900, 2000)?),
        DateResolution::Unknown
    ));
    assert!(matches!(
        MrzDate::parse(b"90<<01", MrzDateRole::Birth)?.resolve(window(1900, 2000)?),
        DateResolution::Partial
    ));
    let leap = MrzDate::parse(b"000229", MrzDateRole::Birth)?;
    assert!(matches!(
        leap.resolve(window(1900, 1900)?),
        DateResolution::OutOfWindow
    ));
    assert!(matches!(
        leap.resolve(window(2000, 2000)?),
        DateResolution::Unique(_)
    ));
    Ok(())
}
#[test]
fn policy_bounds_and_expiry_are_caller_controlled() -> Result<(), MrzErrorReason> {
    let as_of = date(2030, 1, 1)?;
    assert_eq!(
        DateWindow::new(date(2031, 1, 1)?, as_of).err(),
        Some(MrzErrorReason::InvalidPolicy)
    );
    assert_eq!(
        window(1500, 2000).err(),
        Some(MrzErrorReason::InvalidPolicy)
    );
    assert_eq!(
        MrzDatePolicy::new(as_of, window(1900, 2031)?, window(2000, 2050)?).err(),
        Some(MrzErrorReason::InvalidPolicy)
    );
    let policy = MrzDatePolicy::new(as_of, window(1940, 2029)?, window(2020, 2040)?)?;
    let birth = MrzDate::parse(b"900101", MrzDateRole::Birth)?;
    for (expiry, status) in [
        (b"291231", ExpiryStatus::Expired),
        (b"300101", ExpiryStatus::WithinValidity),
        (b"300102", ExpiryStatus::WithinValidity),
        (b"500101", ExpiryStatus::Indeterminate),
    ] {
        let assessment = policy.evaluate(&birth, &MrzDate::parse(expiry, MrzDateRole::Expiry)?);
        assert_eq!(assessment.status, status);
    }
    Ok(())
}
#[test]
fn parsed_unknown_and_partial_birth_dates_remain_incomplete() -> Result<(), DataGroupValidationError>
{
    for layout in LAYOUTS {
        for birth in [b"<<<<<<", b"90<<01"] {
            let mut wire = Wire::new(layout);
            wire.bytes[wire.birth.clone()].copy_from_slice(birth);
            wire.refresh();
            let parsed = parse_mrz(&wire.bytes)?;
            assert!(matches!(
                parsed.date_of_birth().resolve(window(1900, 2020)?),
                DateResolution::Partial | DateResolution::Unknown
            ));
        }
        let mut wire = Wire::new(layout);
        wire.bytes[wire.birth.clone()].copy_from_slice(b"900230");
        wire.refresh();
        assert_eq!(
            parse_mrz(&wire.bytes).err(),
            Some(MrzErrorReason::InvalidDate.into())
        );
    }
    Ok(())
}
#[test]
fn erased_dates_do_not_panic_or_resolve() -> Result<(), MrzErrorReason> {
    let mut birth = MrzDate::parse(b"900101", MrzDateRole::Birth)?;
    birth.zeroize();
    assert!(matches!(
        birth.resolve(window(1900, 2000)?),
        DateResolution::OutOfWindow
    ));
    Ok(())
}
