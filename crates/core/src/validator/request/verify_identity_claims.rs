// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::cbor::claim_key;
use crate::dg::additional_details::DetailTag;
use crate::dg::mrz_info::{DateResolution, DateWindow, MrzDate};
use crate::dg::{dg1, dg11};
use crate::errors::{DataGroupId, ErrorReason, PassportValidationError, ValidationContext};
use crate::models::{ParsedClaimValue, PassportClaims};
use rmrtd_proto::ClaimTag;
use time::macros::format_description;
use time::{Date, UtcDateTime};

// Local issuance policy. DG1 carries a two-digit birth year under Doc 9303-3
// §4.8. Resolve it only where this verifier window identifies a single date.
const MAX_BIRTH_YEAR_OFFSET: i32 = 120;

pub(crate) fn verify_identity_claims(
    claims: &PassportClaims,
    dg1_bytes: &[u8],
    dg11_bytes: Option<&[u8]>,
    at: UtcDateTime,
) -> Result<(), PassportValidationError> {
    let dg1 = dg1::validate_dg1(dg1_bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg1,
            source,
        }
    })?;
    let identity = dg1.mrz().identity();
    let given = identity.secondary_name();
    let family = identity.primary_name();
    for (tag, field, expected) in [
        (ClaimTag::GivenName, ValidationContext::IdGivenName, given),
        (
            ClaimTag::FamilyName,
            ValidationContext::IdFamilyName,
            family,
        ),
        (
            ClaimTag::DocumentNumber,
            ValidationContext::IdDocumentNumber,
            identity.document_number(),
        ),
    ] {
        if claim_text(claims, tag, field)? != expected {
            return Err(mismatch(field));
        }
    }
    let field = ValidationContext::IdFullName;
    let full = claim_text(claims, ClaimTag::FullName, field)?;
    if !joined_name_matches(full, given, family) && !joined_name_matches(full, family, given) {
        return Err(mismatch(field));
    }

    let field = ValidationContext::IdDateOfBirth;
    let birth = claim_text(claims, ClaimTag::DateOfBirth, field)?;
    if birth.len() != "YYYY-MM-DD".len() {
        return Err(mismatch(field));
    }
    let claimed = Date::parse(birth, format_description!("[year]-[month]-[day]"))
        .map_err(|_| mismatch(field))?;
    let dg11 = dg11_bytes
        .map(dg11::validate_dg11)
        .transpose()
        .map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg11,
            source,
        })?;
    let full_birth = dg11
        .as_ref()
        .and_then(|dg11| dg11.details().date(DetailTag::BirthDate))
        .and_then(crate::dg::additional_details::DetailDate::expose_calendar_date);
    verify_birth_date(dg1.mrz().date_of_birth(), claimed, full_birth, at.date())
}

fn verify_birth_date(
    mrz: &MrzDate,
    claimed: Date,
    full_birth: Option<Date>,
    today: Date,
) -> Result<(), PassportValidationError> {
    let field = ValidationContext::IdDateOfBirth;
    // Issuance requires a complete DG1 birth fragment. A full DG11 date
    // can supply the century when its remaining digits agree with DG1.
    let first_year = today
        .year()
        .checked_sub(MAX_BIRTH_YEAR_OFFSET)
        .ok_or_else(|| mismatch(field))?
        .max(1);
    let first = Date::from_ordinal_date(first_year, 1).map_err(|_| mismatch(field))?;
    if claimed < first || claimed > today {
        return Err(mismatch(field));
    }

    if let Some(full_birth) = full_birth {
        let window = DateWindow::new(full_birth, full_birth).map_err(|_| mismatch(field))?;
        if full_birth == claimed && matches!(mrz.resolve(window), DateResolution::Unique(_)) {
            return Ok(());
        }
    } else {
        let window = DateWindow::new(first, today).map_err(|_| mismatch(field))?;
        if let DateResolution::Unique(ref date) = mrz.resolve(window)
            && date.expose_date() == Some(claimed)
        {
            return Ok(());
        }
    }
    Err(mismatch(field))
}

fn joined_name_matches(full: &str, first: &str, second: &str) -> bool {
    if first.is_empty() {
        return full == second;
    }
    if second.is_empty() {
        return full == first;
    }
    full.strip_prefix(first)
        .and_then(|rest| rest.strip_prefix(' '))
        == Some(second)
}

fn claim_text(
    claims: &PassportClaims,
    tag: ClaimTag,
    field: ValidationContext,
) -> Result<&str, PassportValidationError> {
    match claims.get(&claim_key(tag)?) {
        Some(ParsedClaimValue::Text(text)) => Ok(text),
        None => Err(PassportValidationError::MissingField(field)),
        Some(_) => Err(PassportValidationError::InvalidField {
            field,
            reason: ErrorReason::InvalidInput,
        }),
    }
}

fn mismatch(field: ValidationContext) -> PassportValidationError {
    PassportValidationError::InvalidField {
        field,
        reason: ErrorReason::IntegrityHashMismatch,
    }
}

#[cfg(test)]
#[path = "tests/test_identity_claims.rs"]
mod tests;
