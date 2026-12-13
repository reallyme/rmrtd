// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "mrz_family/test_countries.rs"]
mod countries;
#[path = "mrz_family/test_dates.rs"]
mod dates;
#[path = "mrz_family/test_properties.rs"]
mod properties;
#[path = "mrz_family/test_support.rs"]
mod support;
use rmrtd_core::dg::dg1::validate_dg1;
use rmrtd_core::dg::encoding::{LdsEncode, encode_lds_envelope};
use rmrtd_core::dg::mrz_info::{MrzField, NameCompleteness, parse_mrz, parse_mrz_text};
use rmrtd_core::errors::{DataGroupValidationError, MrzErrorReason, ValidationContext};
use support::{LAYOUTS, Layout, Wire, digit};
use zeroize::ZeroizeOnDrop;

#[test]
fn all_layouts_preserve_wire_and_separate_identity() -> Result<(), DataGroupValidationError> {
    for layout in LAYOUTS {
        let wire = Wire::new(layout);
        let parsed = parse_mrz(&wire.bytes)?;
        assert_eq!(parsed.raw(), wire.bytes);
        assert_eq!(parsed.issuer().as_str(), "UTO");
        assert_eq!(parsed.nationality().as_str(), "UTO");
        assert_eq!(parsed.identity().document_number(), "AB123");
        assert_eq!(
            parsed.raw_field(MrzField::DocumentNumber),
            Some(b"AB123<<<<".as_slice())
        );
        assert_eq!(parsed.identity().primary_name(), "SYNTHETIC");
        assert_eq!(parsed.identity().secondary_name(), "ALPHA BETA");
        assert_eq!(parsed.identity().sex().wire_code(), Some(b'F'));
        assert_eq!(
            parsed.identity().name_completeness(),
            NameCompleteness::Padded
        );
        assert_eq!(parsed.encode_mrz().as_slice(), wire.bytes);
        match layout {
            Layout::Td1 | Layout::Td2 | Layout::Td3 => {
                let dg = parsed.encode_dg1()?;
                assert_eq!(validate_dg1(&dg)?.encode_lds()?.as_slice(), dg.as_slice());
            }
            Layout::Mrva | Layout::Mrvb => {
                let expected =
                    DataGroupValidationError::InvalidContent(ValidationContext::Dg1MrzDocumentCode);
                assert_eq!(parsed.encode_dg1().err(), Some(expected.clone()));
                let element = encode_lds_envelope(0x5f1f, parsed.raw())?;
                let dg = encode_lds_envelope(0x61, &element)?;
                assert_eq!(validate_dg1(&dg).err(), Some(expected));
            }
        }
    }
    Ok(())
}
#[test]
fn extended_numbers_use_continuation_and_preserve_optional_remainder()
-> Result<(), DataGroupValidationError> {
    for layout in [Layout::Td1, Layout::Td2] {
        let mut wire = Wire::new(layout);
        wire.extended(b"XY", b"A");
        let parsed = parse_mrz(&wire.bytes)?;
        assert_eq!(parsed.identity().document_number(), "ABC123456XY");
        assert_eq!(parsed.identity().optional_data1(), "A");
        assert_eq!(
            parsed.raw_field(MrzField::DocumentNumber),
            Some(b"ABC123456".as_slice())
        );
        assert_eq!(parsed.encode_mrz().as_slice(), wire.bytes);
    }
    Ok(())
}
#[test]
fn maximum_extended_numbers_and_required_filler() -> Result<(), DataGroupValidationError> {
    for (layout, rest) in [
        (Layout::Td1, b"ABCDEFGHIJKLM".as_slice()),
        (Layout::Td2, b"ABCDE"),
    ] {
        let mut wire = Wire::new(layout);
        wire.extended(rest, b"");
        let parsed = parse_mrz(&wire.bytes)?;
        assert_eq!(
            parsed.identity().document_number().len(),
            9_usize
                .checked_add(rest.len())
                .ok_or(MrzErrorReason::ArithmeticOverflow)?
        );
        assert!(parsed.identity().optional_data1().is_empty());
        let last = wire
            .optional
            .end
            .checked_sub(1)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        wire.bytes[last] = b'A';
        wire.refresh_composite();
        assert_eq!(
            parse_mrz(&wire.bytes).err(),
            Some(MrzErrorReason::InvalidDocumentNumber.into())
        );
    }
    Ok(())
}
#[test]
fn internal_document_fillers_are_preserved_as_data() -> Result<(), DataGroupValidationError> {
    for layout in LAYOUTS {
        let mut wire = Wire::new(layout);
        wire.bytes[wire.number.clone()].copy_from_slice(b"AB<12<<<<");
        wire.refresh();
        assert_eq!(
            parse_mrz(&wire.bytes)?.identity().document_number(),
            "AB<12"
        );
    }
    Ok(())
}

#[test]
fn extended_document_numbers_preserve_spaces_in_all_nine_principal_positions()
-> Result<(), DataGroupValidationError> {
    for layout in [Layout::Td1, Layout::Td2] {
        for (principal, full_number) in [
            (b"AB<123456", "AB<123456XYZ"),
            (b"AB123456<", "AB123456<XYZ"),
        ] {
            let mut wire = Wire::new(layout);
            wire.extended(b"XYZ", b"A");
            wire.bytes[wire.number.clone()].copy_from_slice(principal);
            let continuation_digit = wire
                .optional
                .start
                .checked_add(3)
                .ok_or(MrzErrorReason::ArithmeticOverflow)?;
            wire.bytes[continuation_digit] = digit(full_number.as_bytes());
            wire.refresh_composite();
            let parsed = parse_mrz(&wire.bytes)?;
            assert_eq!(parsed.identity().document_number(), full_number);
            assert_eq!(parsed.identity().optional_data1(), "A");
            assert_eq!(
                parsed.raw_field(MrzField::DocumentNumber),
                Some(principal.as_slice())
            );
            let dg1 = parsed.encode_dg1()?;
            assert_eq!(
                validate_dg1(&dg1)?.mrz().identity().document_number(),
                full_number
            );

            wire.bytes[continuation_digit] = if wire.bytes[continuation_digit] == b'0' {
                b'1'
            } else {
                b'0'
            };
            wire.refresh_composite();
            let digit_context = match layout {
                Layout::Td1 => ValidationContext::Dg1Td1DocumentNumberCheckDigit,
                _ => ValidationContext::Dg1Td2DocumentNumberCheckDigit,
            };
            assert_eq!(
                parse_mrz(&wire.bytes).err(),
                Some(DataGroupValidationError::InvalidContent(digit_context))
            );
        }
    }
    Ok(())
}
#[test]
fn extended_number_continuation_spaces_require_an_unambiguous_boundary()
-> Result<(), DataGroupValidationError> {
    for layout in [Layout::Td1, Layout::Td2] {
        for (continuation, expected) in [
            (b"X<Y", "ABC123456X<Y"),
            (b"<XY", "ABC123456<XY"),
            (b"X<<", "ABC123456X<<"),
        ] {
            let mut wire = Wire::new(layout);
            wire.extended(continuation, b"A");
            let parsed = parse_mrz(&wire.bytes)?;
            assert_eq!(parsed.identity().document_number(), expected);
            assert_eq!(parsed.identity().optional_data1(), "A");
            let dg1 = parsed.encode_dg1()?;
            assert_eq!(
                validate_dg1(&dg1)?.mrz().identity().document_number(),
                expected
            );

            let end = wire
                .optional
                .start
                .checked_add(continuation.len())
                .ok_or(MrzErrorReason::ArithmeticOverflow)?;
            let alternate = if wire.bytes[end] == b'0' { b'1' } else { b'0' };
            wire.bytes[end] = alternate;
            wire.refresh_composite();
            assert!(parse_mrz(&wire.bytes).is_err());
        }
    }
    let mut ambiguous = Wire::new(Layout::Td1);
    let continuation = b"X<Y";
    let first_digit = digit(b"ABC123456X<Y");
    let mut longer = b"ABC123456X<Y".to_vec();
    longer.extend_from_slice(&[first_digit, b'<']);
    let second_digit = digit(&longer);
    ambiguous.extended(continuation, &[second_digit, b'<']);
    assert_eq!(
        parse_mrz(&ambiguous.bytes).err(),
        Some(MrzErrorReason::InvalidDocumentNumber.into())
    );
    Ok(())
}

#[test]
fn invalid_first_continuation_digit_cannot_move_an_established_boundary()
-> Result<(), DataGroupValidationError> {
    let mut wire = Wire::new(Layout::Td2);
    let digit_index = wire
        .optional
        .start
        .checked_add(2)
        .ok_or(MrzErrorReason::ArithmeticOverflow)?;
    let wrong = if digit(b"ABC123456XY") == b'0' {
        b'1'
    } else {
        b'0'
    };
    let longer = [b"ABC123456XY".as_slice(), &[wrong, b'<']].concat();
    wire.extended(b"XY", &[digit(&longer), b'<']);
    wire.bytes[digit_index] = wrong;
    wire.refresh_composite();
    assert_eq!(
        parse_mrz(&wire.bytes).err(),
        Some(DataGroupValidationError::InvalidContent(
            ValidationContext::Dg1Td2DocumentNumberCheckDigit
        ))
    );
    Ok(())
}

#[test]
fn invalid_extended_number_forms_fail_closed() -> Result<(), DataGroupValidationError> {
    for layout in [Layout::Td1, Layout::Td2] {
        for optional in [b"<<<<<<".as_slice(), b"A<<<<<", b"ABX<<<"] {
            let mut wire = Wire::new(layout);
            wire.extended(b"XY", b"");
            wire.bytes[wire.optional.clone()].fill(b'<');
            for (slot, b) in wire.bytes[wire.optional.clone()].iter_mut().zip(optional) {
                *slot = *b;
            }
            wire.refresh_composite();
            assert!(parse_mrz(&wire.bytes).is_err());
        }
        let mut blank = Wire::new(layout);
        blank.extended(b"<<", b"");
        blank.bytes[blank.number.clone()].fill(b'<');
        blank.bytes[blank.optional.clone()].fill(b'<');
        let digit = blank
            .optional
            .start
            .checked_add(2)
            .ok_or(MrzErrorReason::ArithmeticOverflow)?;
        blank.bytes[digit] = b'0';
        blank.refresh_composite();
        assert_eq!(
            parse_mrz(&blank.bytes).err(),
            Some(MrzErrorReason::InvalidDocumentNumber.into())
        );
    }
    Ok(())
}
#[test]
fn every_check_digit_is_enforced_for_all_layouts() {
    for layout in LAYOUTS {
        let wire = Wire::new(layout);
        for index in [
            Some(wire.doc_digit),
            Some(wire.birth.end),
            Some(wire.expiry.end),
            wire.composite,
            if matches!(layout, Layout::Td3) {
                Some(86)
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        {
            let mut bytes = wire.bytes.clone();
            bytes[index] = if bytes[index] == b'9' {
                b'0'
            } else {
                bytes[index] + 1
            };
            assert!(parse_mrz(&bytes).is_err(), "{layout:?} position {index}");
        }
    }
}
#[test]
fn td1_and_td3_composites_keep_short_number_padding() -> Result<(), DataGroupValidationError> {
    for layout in [Layout::Td1, Layout::Td3] {
        let mut wire = Wire::new(layout);
        wire.bytes[wire.optional.start] = b'A';
        wire.refresh();
        parse_mrz(&wire.bytes)?;
        let mut wrong = Vec::new();
        match layout {
            Layout::Td1 => {
                wrong.extend_from_slice(b"AB123");
                wrong.push(wire.bytes[14]);
                wrong.extend_from_slice(&wire.bytes[15..37]);
                wrong.extend_from_slice(&wire.bytes[38..45]);
                wrong.extend_from_slice(&wire.bytes[48..59]);
            }
            _ => {
                wrong.extend_from_slice(b"AB123");
                wrong.push(wire.bytes[53]);
                wrong.extend_from_slice(&wire.bytes[57..64]);
                wrong.extend_from_slice(&wire.bytes[65..87]);
            }
        }
        if let Some(index) = wire.composite {
            assert_ne!(digit(&wrong), wire.bytes[index]);
            wire.bytes[index] = digit(&wrong);
            assert!(parse_mrz(&wire.bytes).is_err());
        }
    }
    Ok(())
}
#[test]
fn optional_check_digit_filler_requires_unused_field() -> Result<(), DataGroupValidationError> {
    let mut wire = Wire::new(Layout::Td3);
    wire.bytes[86] = b'<';
    wire.refresh_composite();
    parse_mrz(&wire.bytes)?;
    wire.bytes[72] = b'0';
    wire.refresh();
    wire.bytes[86] = b'<';
    wire.refresh_composite();
    assert_eq!(
        parse_mrz(&wire.bytes).err(),
        Some(DataGroupValidationError::InvalidContent(
            ValidationContext::Dg1Td3PersonalNumberCheckDigit
        ))
    );
    Ok(())
}
#[test]
fn field_alphabets_and_document_code_restrictions() -> Result<(), DataGroupValidationError> {
    for layout in LAYOUTS {
        for sex in *b"MF<" {
            let mut wire = Wire::new(layout);
            wire.bytes[wire.sex] = sex;
            parse_mrz(&wire.bytes)?;
        }
        let mut wire = Wire::new(layout);
        wire.bytes[wire.sex] = b'X';
        assert_eq!(
            parse_mrz(&wire.bytes).err(),
            Some(MrzErrorReason::InvalidSex.into())
        );
        for byte in 0..=255_u8 {
            let mut wire = Wire::new(layout);
            wire.bytes[wire.names.start] = byte;
            if byte.is_ascii_uppercase() || byte == b'<' {
                continue;
            }
            assert!(parse_mrz(&wire.bytes).is_err());
        }
    }
    for (layout, code) in [
        (Layout::Td1, b"IV"),
        (Layout::Td1, b"AI"),
        (Layout::Td2, b"IV"),
        (Layout::Td2, b"AC"),
    ] {
        let mut wire = Wire::new(layout);
        wire.bytes[..2].copy_from_slice(code);
        assert_eq!(
            parse_mrz(&wire.bytes).err(),
            Some(DataGroupValidationError::InvalidContent(
                ValidationContext::Dg1MrzDocumentCode
            ))
        );
    }
    let mut crew = Wire::new(Layout::Td1);
    crew.bytes[..2].copy_from_slice(b"AC");
    parse_mrz(&crew.bytes)?;
    Ok(())
}
#[test]
fn names_optional_fields_and_possible_truncation() -> Result<(), DataGroupValidationError> {
    let mut wire = Wire::new(Layout::Td1);
    wire.bytes[wire.names.clone()].fill(b'A');
    wire.bytes[48..51].copy_from_slice(b"XYZ");
    wire.refresh();
    let parsed = parse_mrz(&wire.bytes)?;
    assert_eq!(
        parsed.identity().name_completeness(),
        NameCompleteness::PossiblyTruncated
    );
    assert_eq!(parsed.identity().secondary_name(), "");
    assert_eq!(parsed.identity().optional_data2(), "XYZ");
    wire.bytes[wire.names.clone()].fill(b'<');
    assert_eq!(
        parse_mrz(&wire.bytes).err(),
        Some(MrzErrorReason::InvalidName.into())
    );
    Ok(())
}
#[test]
fn text_adapter_requires_exact_lines() -> Result<(), DataGroupValidationError> {
    for layout in LAYOUTS {
        let wire = Wire::new(layout);
        let width = if matches!(layout, Layout::Td1) {
            30
        } else {
            wire.bytes.len() / 2
        };
        let lines: Vec<_> = wire
            .bytes
            .chunks(width)
            .map(|bytes| std::str::from_utf8(bytes).unwrap_or(""))
            .collect();
        for separator in ["\n", "\r\n"] {
            let text = lines.join(separator) + separator;
            assert_eq!(parse_mrz_text(&text)?.raw(), wire.bytes);
        }
        assert!(parse_mrz_text(&(lines.join("\n") + "\n\n")).is_err());
        assert!(parse_mrz_text(&lines.join(" ")).is_err());
    }
    Ok(())
}
#[test]
fn dg1_rejects_duplicate_extra_and_truncated_children() -> Result<(), DataGroupValidationError> {
    let wire = Wire::new(Layout::Td3);
    let child = encode_lds_envelope(0x5f1f, &wire.bytes)?;
    for (extra, reason) in [
        (child.clone(), MrzErrorReason::DuplicateField),
        (
            encode_lds_envelope(0x5f20, b"A")?,
            MrzErrorReason::UnexpectedField,
        ),
    ] {
        let mut payload = child.to_vec();
        payload.extend_from_slice(&extra);
        assert_eq!(
            validate_dg1(&encode_lds_envelope(0x61, &payload)?).err(),
            Some(reason.into())
        );
    }
    let encoded = encode_lds_envelope(0x61, &child)?;
    for length in 0..encoded.len() {
        assert!(validate_dg1(&encoded[..length]).is_err());
    }
    Ok(())
}
#[test]
fn owners_redact_and_keep_protected_clones() -> Result<(), DataGroupValidationError> {
    fn protected<T: ZeroizeOnDrop>(_: &T) {}
    let wire = Wire::new(Layout::Td3);
    let parsed = parse_mrz(&wire.bytes)?;
    protected(&parsed);
    protected(parsed.identity());
    protected(parsed.identity().sex());
    protected(parsed.date_of_birth());
    assert!(!format!("{parsed:?} {:?}", parsed.identity()).contains("SYNTHETIC"));
    let copy = parsed.clone();
    drop(parsed);
    assert_eq!(copy.raw(), wire.bytes);
    Ok(())
}

#[test]
fn name_components_cannot_start_with_padding_or_repeat_identifier_separator() {
    for layout in LAYOUTS {
        for name in [
            b"<SMITH<<JOHN".as_slice(),
            b"SMITH<<JOHN<<ALPHA",
            b"SMITH<<<JOHN",
        ] {
            let mut wire = Wire::new(layout);
            wire.bytes[wire.names.clone()].fill(b'<');
            for (slot, byte) in wire.bytes[wire.names.clone()].iter_mut().zip(name) {
                *slot = *byte;
            }
            assert_eq!(
                parse_mrz(&wire.bytes).err(),
                Some(MrzErrorReason::InvalidName.into())
            );
        }
    }
}

#[test]
fn definite_ber_dg1_lengths_preserve_received_hash_input() -> Result<(), DataGroupValidationError> {
    let wire = Wire::new(Layout::Td3);
    let mut encoded = vec![0x61, 0x81, 0x5c, 0x5f, 0x1f, 0x81, 0x58];
    encoded.extend_from_slice(&wire.bytes);
    let parsed = validate_dg1(&encoded)?;
    assert_eq!(parsed.mrz().raw(), wire.bytes);
    assert_eq!(parsed.encode_lds()?.as_slice(), encoded);
    Ok(())
}
