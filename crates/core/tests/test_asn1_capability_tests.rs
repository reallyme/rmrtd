// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest::prelude::{prop_assert_eq, proptest};
use rmrtd_core::errors::BerTlvErrorReason;
use rmrtd_core::parsing::asn1::{
    Asn1Error, Asn1ErrorReason, DerValue, MAX_INTEGER_BYTES, SignedInteger, Tag, TagClass, TagForm,
    TaggedFields, TaggingMode, UnknownFieldPolicy, encode_boolean, encode_integer,
    encode_octet_boolean, encode_octet_integer, encode_sequence, encode_tagged, encode_value,
};

#[test]
fn bit_string_requires_its_unused_bits_octet_even_when_the_value_is_empty() {
    // X.690 8.6.2.2 requires the initial octet even for an empty BIT STRING.
    for raw in [&[3, 0][..], &[48, 2, 3, 0], &[3, 2, 1, 1]] {
        assert!(matches!(
            DerValue::parse(raw),
            Err(Asn1Error(Asn1ErrorReason::Framing(
                BerTlvErrorReason::InvalidBitString
            )))
        ));
    }
    assert!(DerValue::parse(&[3, 1, 0]).is_ok());
}

#[test]
fn independent_signed_and_boolean_encodings() -> Result<(), Asn1Error> {
    for (number, bytes) in [
        (0, vec![2, 1, 0]),
        (127, vec![2, 1, 127]),
        (128, vec![2, 2, 0, 128]),
        (-128, vec![2, 1, 128]),
        (-129, vec![2, 2, 255, 127]),
        (i64::MAX, vec![2, 8, 127, 255, 255, 255, 255, 255, 255, 255]),
        (i64::MIN, vec![2, 8, 128, 0, 0, 0, 0, 0, 0, 0]),
    ] {
        assert_eq!(encode_integer(number)?.as_slice(), bytes);
        assert_eq!(DerValue::parse(&bytes)?.integer()?.to_i64()?, number);
        let mut octets = bytes.clone();
        octets[0] = 4;
        assert_eq!(encode_octet_integer(number)?.as_slice(), octets);
        assert_eq!(DerValue::parse(&octets)?.octet_integer()?.to_i64()?, number);
    }
    assert_eq!(encode_boolean(true)?.as_slice(), [1, 1, 255]);
    assert_eq!(encode_boolean(false)?.as_slice(), [1, 1, 0]);
    assert_eq!(encode_octet_boolean(true)?.as_slice(), [4, 1, 255]);
    assert!(DerValue::parse(&[4, 1, 255])?.octet_boolean()?);
    Ok(())
}

#[test]
fn scalar_profiles_reject_wrong_types_widths_signs_and_ranges() -> Result<(), Asn1Error> {
    for contents in [&[][..], &[0, 1], &[255, 128]] {
        assert!(matches!(
            SignedInteger::from_contents(contents),
            Err(Asn1Error(Asn1ErrorReason::Framing(
                BerTlvErrorReason::InvalidInteger
            )))
        ));
    }
    let large = vec![1; MAX_INTEGER_BYTES];
    assert_eq!(SignedInteger::from_contents(&large)?.contents(), large);
    assert!(matches!(
        SignedInteger::from_contents(&large)?.to_i64(),
        Err(Asn1Error(Asn1ErrorReason::IntegerRange))
    ));
    assert!(matches!(
        SignedInteger::from_contents(&vec![1; MAX_INTEGER_BYTES + 1]),
        Err(Asn1Error(Asn1ErrorReason::IntegerRange))
    ));
    assert!(matches!(
        SignedInteger::from_contents(&[0, 128, 0, 0, 0])?.to_i32(),
        Err(Asn1Error(Asn1ErrorReason::IntegerRange))
    ));
    for invalid in [vec![4, 0], vec![4, 2, 0, 0], vec![4, 1, 1], vec![4, 1, 128]] {
        assert!(matches!(
            DerValue::parse(&invalid)?.octet_boolean(),
            Err(Asn1Error(Asn1ErrorReason::Framing(
                BerTlvErrorReason::InvalidBoolean
            )))
        ));
    }
    assert!(matches!(
        DerValue::parse(&[4, 1, 0])?.boolean(),
        Err(Asn1Error(Asn1ErrorReason::TagMismatch))
    ));
    assert!(matches!(
        DerValue::parse(&[2, 1, 0])?.octet_integer(),
        Err(Asn1Error(Asn1ErrorReason::TagMismatch))
    ));
    Ok(())
}

#[test]
fn tag_classes_numbers_forms_and_explicit_content_are_independent() -> Result<(), Asn1Error> {
    let context = Tag::new(TagClass::ContextSpecific, 31, TagForm::Constructed)?;
    let encoded = encode_tagged(context, DerValue::parse(&[2, 1, 1])?, TaggingMode::Explicit)?;
    assert_eq!(encoded.as_slice(), [0xBF, 0x1F, 3, 2, 1, 1]);
    assert_eq!(
        DerValue::parse(&encoded)?
            .explicit(context)?
            .integer()?
            .to_i32()?,
        1
    );
    for wrong in [
        Tag::new(TagClass::Application, 31, TagForm::Constructed)?,
        Tag::new(TagClass::ContextSpecific, 30, TagForm::Constructed)?,
        Tag::new(TagClass::ContextSpecific, 31, TagForm::Primitive)?,
    ] {
        assert!(matches!(
            DerValue::parse(&encoded)?.expect_tag(wrong),
            Err(Asn1Error(Asn1ErrorReason::TagMismatch))
        ));
    }
    assert!(
        DerValue::parse(&[0xA0, 0])?
            .explicit(Tag::new(
                TagClass::ContextSpecific,
                0,
                TagForm::Constructed
            )?)
            .is_err()
    );
    assert!(
        DerValue::parse(&[0xA0, 4, 5, 0, 5, 0])?
            .explicit(Tag::new(
                TagClass::ContextSpecific,
                0,
                TagForm::Constructed
            )?)
            .is_err()
    );
    assert_eq!(
        encode_tagged(
            Tag::new(TagClass::ContextSpecific, 0, TagForm::Primitive)?,
            DerValue::parse(&[2, 1, 127])?,
            TaggingMode::Implicit
        )?
        .as_slice(),
        [128, 1, 127]
    );
    Ok(())
}

#[test]
fn ordered_sequences_and_tagged_schema_policies() -> Result<(), Asn1Error> {
    let input = [0x30, 6, 0x80, 1, 1, 0x81, 1, 2];
    let first = Tag::new(TagClass::ContextSpecific, 0, TagForm::Primitive)?;
    let second = Tag::new(TagClass::ContextSpecific, 1, TagForm::Primitive)?;
    let parsed = DerValue::parse(&input)?;
    let fields = TaggedFields::parse(parsed, &[first, second], UnknownFieldPolicy::Reject)?;
    assert_eq!(fields.fields()[0].tag(), first);
    assert_eq!(fields.get(second).map(DerValue::contents), Some(&[2][..]));
    assert_eq!(encode_sequence(&parsed.sequence()?)?.as_slice(), input);
    assert!(matches!(
        TaggedFields::parse(parsed, &[first], UnknownFieldPolicy::Reject),
        Err(Asn1Error(Asn1ErrorReason::UnknownField))
    ));
    assert_eq!(
        TaggedFields::parse(parsed, &[first], UnknownFieldPolicy::Preserve)?
            .fields()
            .len(),
        2
    );
    assert!(matches!(
        TaggedFields::parse(parsed, &[first, first], UnknownFieldPolicy::Preserve),
        Err(Asn1Error(Asn1ErrorReason::InvalidPolicy))
    ));
    assert!(matches!(
        TaggedFields::parse(
            DerValue::parse(&[0x30, 4, 0x80, 0, 0xA0, 0])?,
            &[],
            UnknownFieldPolicy::Preserve
        ),
        Err(Asn1Error(Asn1ErrorReason::DuplicateTag))
    ));
    let different_classes = [0x30, 4, 0x40, 0, 0x80, 0];
    assert_eq!(
        TaggedFields::parse(
            DerValue::parse(&different_classes)?,
            &[],
            UnknownFieldPolicy::Preserve
        )?
        .fields()
        .len(),
        2
    );
    assert!(matches!(
        TaggedFields::parse(
            DerValue::parse(&[0x30, 2, 5, 0])?,
            &[],
            UnknownFieldPolicy::Preserve
        ),
        Err(Asn1Error(Asn1ErrorReason::UntaggedField))
    ));
    assert!(DerValue::parse(&[0x30, 0])?.is_sequence_of_sequences()?);
    assert!(DerValue::parse(&[0x30, 4, 0x30, 0, 0x30, 0])?.is_sequence_of_sequences()?);
    assert!(!DerValue::parse(&[0x30, 2, 5, 0])?.is_sequence_of_sequences()?);
    assert!(DerValue::parse(&[5, 0])?.sequence().is_err());
    Ok(())
}

#[test]
fn encoding_limits_and_all_identifier_width_boundaries() -> Result<(), Asn1Error> {
    for (number, expected) in [
        (0, vec![0x80, 0]),
        (30, vec![0x9E, 0]),
        (31, vec![0x9F, 0x1F, 0]),
        (127, vec![0x9F, 0x7F, 0]),
        (128, vec![0x9F, 0x81, 0, 0]),
        (16383, vec![0x9F, 0xFF, 0x7F, 0]),
        (16384, vec![0x9F, 0x81, 0x80, 0, 0]),
        (Tag::MAX_NUMBER, vec![0x9F, 0xFF, 0xFF, 0x7F, 0]),
    ] {
        assert_eq!(
            encode_value(
                Tag::new(TagClass::ContextSpecific, number, TagForm::Primitive)?,
                &[]
            )?
            .as_slice(),
            expected
        );
    }
    assert!(matches!(
        DerValue::parse(&[0x30, 2, 5, 0])?.explicit(Tag::SEQUENCE),
        Err(Asn1Error(Asn1ErrorReason::InvalidPolicy))
    ));
    for class in [
        TagClass::Application,
        TagClass::ContextSpecific,
        TagClass::Private,
    ] {
        for number in (0..=256).chain([16383, 16384, Tag::MAX_NUMBER]) {
            for form in [TagForm::Primitive, TagForm::Constructed] {
                let tag = Tag::new(class, number, form)?;
                let encoded = encode_value(tag, &[])?;
                assert_eq!(DerValue::parse(&encoded)?.tag(), tag);
            }
        }
    }
    assert!(Tag::new(TagClass::Private, Tag::MAX_NUMBER + 1, TagForm::Primitive).is_err());
    assert!(matches!(
        encode_sequence(&vec![DerValue::parse(&[5, 0])?; 65]),
        Err(Asn1Error(Asn1ErrorReason::Framing(
            BerTlvErrorReason::TooManyChildren
        )))
    ));
    for len in [0, 1, 127, 128, 255, 256, 65535, 65536] {
        let data = zeroize::Zeroizing::new(vec![0xA5; len]);
        let encoded = encode_value(Tag::OCTET_STRING, &data)?;
        assert_eq!(DerValue::parse(&encoded)?.contents(), data.as_slice());
    }
    let invalid = encode_value(Tag::BOOLEAN, &[1]);
    assert!(matches!(
        invalid,
        Err(Asn1Error(Asn1ErrorReason::Framing(
            BerTlvErrorReason::InvalidBoolean
        )))
    ));
    Ok(())
}

proptest! {
    #[test]
    fn all_machine_integers_have_canonical_lossless_encoding(value in proptest::num::i64::ANY) {
        let result = encode_integer(value).and_then(|bytes| DerValue::parse(&bytes)?.integer()?.to_i64());
        prop_assert_eq!(result, Ok(value));
    }
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
        if let Ok(value) = DerValue::parse(&bytes) {
            let _ = value.integer().and_then(SignedInteger::to_i64);
            let _ = value.boolean();
            let _ = value.sequence();
            let _ = TaggedFields::parse(value,&[],UnknownFieldPolicy::Preserve);
        }
    }
}
