// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::verify_birth_date;
use crate::dg::mrz_info::{MrzDate, MrzDateRole};
use crate::errors::{ErrorReason, MrzErrorReason, PassportValidationError, ValidationContext};
use time::macros::date;

#[test]
fn full_dg11_birth_date_must_agree_with_claim_and_dg1() -> Result<(), MrzErrorReason> {
    let mrz = MrzDate::parse(b"100102", MrzDateRole::Birth)?;
    let today = date!(2026 - 07 - 03);
    let earlier = date!(1910 - 01 - 02);
    let later = date!(2010 - 01 - 02);
    let wrong_day = date!(2010 - 01 - 03);

    assert!(verify_birth_date(&mrz, earlier, Some(earlier), today).is_ok());
    assert!(verify_birth_date(&mrz, later, Some(later), today).is_ok());
    for (claim, dg11) in [
        (earlier, None),
        (later, None),
        (later, Some(earlier)),
        (wrong_day, Some(wrong_day)),
    ] {
        assert_birth_mismatch(verify_birth_date(&mrz, claim, dg11, today));
    }
    Ok(())
}

#[test]
fn partial_mrz_birth_date_cannot_establish_a_complete_identity() -> Result<(), MrzErrorReason> {
    let mrz = MrzDate::parse(b"74<<12", MrzDateRole::Birth)?;
    let today = date!(2026 - 07 - 03);
    let claimed = date!(1974 - 08 - 12);
    assert_birth_mismatch(verify_birth_date(&mrz, claimed, None, today));
    Ok(())
}

fn assert_birth_mismatch(result: Result<(), PassportValidationError>) {
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidField {
            field: ValidationContext::IdDateOfBirth,
            reason: ErrorReason::IntegrityHashMismatch,
        })
    ));
}
