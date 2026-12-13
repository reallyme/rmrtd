// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{ClaimInputView, MAX_CBOR_PAYLOAD_BYTES};
use crate::errors::{ErrorReason, PassportValidationError};
use time::Date;
use time::macros::format_description;

pub(super) fn validate_input(input: &ClaimInputView<'_>) -> Result<Date, PassportValidationError> {
    validate_text_budget(input)?;
    validate_len32(
        crate::errors::ValidationContext::PassChipId,
        input.pass_chip_id,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PassDg1Hash,
        input.pass_dg1_hash,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PassDg2Hash,
        input.pass_dg2_hash,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PassDg11Hash,
        input.pass_dg11_hash,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PassDg12Hash,
        input.pass_dg12_hash,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PassDocCompositeHash,
        input.pass_doc_composite_hash,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PassDocNumberHash,
        input.pass_doc_number_hash,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PhotoDigest,
        input.photo_digest,
    )?;
    validate_len32(
        crate::errors::ValidationContext::PhotoCipherDigest,
        input.photo_cipher_digest,
    )?;

    let date_of_birth = parse_date(
        input.id_date_of_birth,
        crate::errors::ValidationContext::IdDateOfBirth,
    )?;
    let _ = parse_date(
        input.id_date_of_issue,
        crate::errors::ValidationContext::IdDateOfIssue,
    )?;
    let _ = parse_date(
        input.id_date_of_expiry,
        crate::errors::ValidationContext::IdDateOfExpiry,
    )?;

    if input.id_nationality.len() != 3 {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::IdNationality,
            reason: ErrorReason::InvalidInput,
        });
    }
    if input.id_issuing_state.len() != 3 {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::IdIssuingState,
            reason: ErrorReason::InvalidInput,
        });
    }

    Ok(date_of_birth)
}

fn validate_text_budget(input: &ClaimInputView<'_>) -> Result<(), PassportValidationError> {
    let fields = [
        input.id_full_name,
        input.id_given_name,
        input.id_family_name,
        input.id_date_of_birth,
        input.id_sex,
        input.id_nationality,
        input.id_issuing_state,
        input.id_place_of_birth.unwrap_or_default(),
        input.id_document_type,
        input.id_document_number,
        input.id_date_of_issue,
        input.id_date_of_expiry,
        input.photo_url,
        input.photo_enc_alg,
        input.photo_enc_key_ref,
        input.photo_mime,
    ];
    // Reject oversized borrowed input before any claim value is copied. The
    // shared encoder checks the exact size including keys and CBOR framing.
    fields.into_iter().try_fold(0_usize, |size, field| {
        size.checked_add(field.len())
            .filter(|&total| total <= MAX_CBOR_PAYLOAD_BYTES)
            .ok_or(PassportValidationError::CborDecode(
                ErrorReason::SizeViolation,
            ))
    })?;
    Ok(())
}

pub(super) fn validate_len32(
    field: crate::errors::ValidationContext,
    bytes: &[u8],
) -> Result<(), PassportValidationError> {
    if bytes.len() == 32 {
        Ok(())
    } else {
        Err(PassportValidationError::InvalidHashLength {
            field,
            actual: bytes.len(),
        })
    }
}

fn parse_date(
    value: &str,
    field: crate::errors::ValidationContext,
) -> Result<Date, PassportValidationError> {
    const DATE_LENGTH: usize = "YYYY-MM-DD".len();
    let invalid = PassportValidationError::InvalidField {
        field,
        reason: ErrorReason::ParseFailed,
    };
    // The original text is included in the claim preimage. Require the wire
    // representation here so equivalent dates cannot produce different preimages.
    if value.len() != DATE_LENGTH {
        return Err(invalid);
    }
    Date::parse(value, format_description!("[year]-[month]-[day]")).map_err(|_| invalid)
}

pub(super) fn is_age_at_least(dob: Date, today: Date, threshold: i32) -> bool {
    let (today_year, today_month, today_day) = today.to_calendar_date();
    let (birth_year, birth_month, birth_day) = dob.to_calendar_date();
    let mut age = today_year - birth_year;
    if (u8::from(today_month), today_day) < (u8::from(birth_month), birth_day) {
        age -= 1;
    }
    age >= threshold
}
