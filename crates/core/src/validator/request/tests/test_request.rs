// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::derive_identity_from_dg1_and_dg11;
use crate::dg::dg1::{Dg1Validation, validate_dg1};
use crate::dg::dg11::validate_dg11;
use crate::errors::DataGroupValidationError;

#[test]
fn derived_identity_uses_dg11_name_when_present() -> Result<(), DataGroupValidationError> {
    let dg1 = sample_identity(b"P<", b"MRZLAST<<MRZFIRST", b"12345")?;

    let mut body = crate::dg::encoding::encode_lds_envelope(
        0x5c,
        &[0x5f, 0x0e, 0x5f, 0x10, 0x5f, 0x11, 0x5f, 0x42, 0x5f, 0x12],
    )?
    .to_vec();
    for (tag, value) in [
        (0x5f0e, b"DOE<<JANE<ANN".as_slice()),
        (0x5f10, b"PERS123"),
        (0x5f11, b"LONDON"),
        (0x5f42, b"10 DOWNING STREET"),
        (0x5f12, b"+44"),
    ] {
        body.extend_from_slice(&crate::dg::encoding::encode_lds_envelope(tag, value)?);
    }
    let dg11 = validate_dg11(&crate::dg::encoding::encode_lds_envelope(0x6b, &body)?)?;

    let out = derive_identity_from_dg1_and_dg11(&dg1, Some(&dg11));
    assert_eq!(out.document_type.as_deref(), Some("P"));
    assert_eq!(out.last_name.as_deref(), Some("DOE"));
    assert_eq!(out.first_name.as_deref(), Some("JANE ANN"));
    assert_eq!(out.place_of_birth.as_deref(), Some("LONDON"));
    assert_eq!(out.personal_number.as_deref(), Some("PERS123"));
    Ok(())
}

#[test]
fn derived_identity_falls_back_to_dg1_when_dg11_missing() -> Result<(), DataGroupValidationError> {
    let dg1 = sample_identity(b"ID", b"SMITH<<JOHN<P", b"AB12")?;

    let out = derive_identity_from_dg1_and_dg11(&dg1, None);
    assert_eq!(out.document_type.as_deref(), Some("I"));
    assert_eq!(out.document_sub_type.as_deref(), Some("D"));
    assert_eq!(out.document_number.as_deref(), Some("AB12"));
    assert_eq!(out.last_name.as_deref(), Some("SMITH"));
    assert_eq!(out.first_name.as_deref(), Some("JOHN P"));
    assert_eq!(out.personal_number.as_deref(), None);
    assert_eq!(out.issuing_authority.as_deref(), Some("USA"));
    Ok(())
}

fn sample_identity(
    code: &[u8; 2],
    name: &[u8],
    number: &[u8],
) -> Result<Dg1Validation, DataGroupValidationError> {
    use crate::dg::encoding::encode_lds_envelope;
    use crate::dg::mrz_info::check_digit;
    let td1 = code[0] == b'I';
    let mut raw = vec![b'<'; if td1 { 90 } else { 88 }];
    raw[..2].copy_from_slice(code);
    raw[2..5].copy_from_slice(b"USA");
    let (num, nd, birth, bd, sex, expiry, ed, nationality, names) = if td1 {
        (5, 14, 30, 36, 37, 38, 44, 45, 60)
    } else {
        (44, 53, 57, 63, 64, 65, 71, 54, 5)
    };
    let range =
        |start: usize, length: usize| -> Result<std::ops::Range<usize>, DataGroupValidationError> {
            Ok(start
                ..start
                    .checked_add(length)
                    .ok_or(crate::errors::MrzErrorReason::ArithmeticOverflow)?)
        };
    raw[range(num, number.len())?].copy_from_slice(number);
    raw[nd] = check_digit(&raw[num..nd], false)?;
    raw[birth..bd].copy_from_slice(b"900101");
    raw[bd] = check_digit(&raw[birth..bd], false)?;
    raw[sex] = b'M';
    raw[expiry..ed].copy_from_slice(b"300101");
    raw[ed] = check_digit(&raw[expiry..ed], false)?;
    raw[range(nationality, 3)?].copy_from_slice(b"USA");
    raw[range(names, name.len())?].copy_from_slice(name);
    let composite = if td1 {
        [&raw[5..30], &raw[30..37], &raw[38..45], &raw[48..59]].concat()
    } else {
        raw[86] = b'<';
        [&raw[44..54], &raw[57..64], &raw[65..87]].concat()
    };
    raw[if td1 { 59 } else { 87 }] = check_digit(&composite, false)?;
    validate_dg1(&encode_lds_envelope(
        0x61,
        &encode_lds_envelope(0x5F1F, &raw)?,
    )?)
}

#[test]
fn derived_identity_uses_extended_number_without_guessing_optional_personal_number()
-> Result<(), DataGroupValidationError> {
    let raw =
        hex::decode(include_str!("../../../../../../vectors/positive/mrz_td1_extended.hex").trim())
            .map_err(|_| {
                DataGroupValidationError::InvalidContent(crate::errors::ValidationContext::Dg1Mrz)
            })?;
    let child = crate::dg::encoding::encode_lds_envelope(0x5f1f, &raw)?;
    let dg1 = validate_dg1(&crate::dg::encoding::encode_lds_envelope(0x61, &child)?)?;
    let identity = derive_identity_from_dg1_and_dg11(&dg1, None);
    assert_eq!(identity.document_number.as_deref(), Some("ABC123456XY"));
    assert_eq!(dg1.mrz().identity().optional_data1(), "A");
    assert_eq!(identity.personal_number, None);
    let internal = sample_identity(b"P<", b"SMITH<<JOHN", b"AB<12")?;
    assert_eq!(
        derive_identity_from_dg1_and_dg11(&internal, None)
            .document_number
            .as_deref(),
        Some("AB<12")
    );
    Ok(())
}
