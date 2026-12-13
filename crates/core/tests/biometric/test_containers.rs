// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{group, header, template, tlv};
use rmrtd_core::dg::biometric::{
    BiometricDataGroup, BiometricDataGroupView, BiometricEncoding, BiometricFormat, BiometricGroup,
    BiometricGroupView, BiometricKind, BiometricTemplate, BiometricTemplateView,
    MAX_AGGREGATE_BIOMETRIC_BYTES, MAX_BIOMETRIC_BLOCK_BYTES, MAX_BIOMETRIC_CONTAINER_BYTES,
    MAX_ISSUER_DATA_BYTES,
};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
#[test]
fn every_count_byte_and_all_three_group_kinds_are_accounted_for()
-> Result<(), DataGroupValidationError> {
    for format in [
        BiometricFormat::Face19794,
        BiometricFormat::Finger19794,
        BiometricFormat::Iris19794,
    ] {
        let record = template(&header(format)?, 0x5f2e, b"x")?;
        for count in 0..=255_u8 {
            let wire = group(&[count], &vec![record.clone(); usize::from(count)])?;
            let parsed = BiometricGroupView::parse(&wire, format.kind());
            if format.kind() == BiometricKind::Face && !(1..=9).contains(&count) {
                assert_eq!(parsed.err(), Some(Reason::CountRange.into()));
            } else {
                assert_eq!(parsed?.templates().len(), usize::from(count));
            }
        }
    }
    Ok(())
}
#[test]
fn literal_icao_empty_group_and_single_template_encodings_are_independent()
-> Result<(), DataGroupValidationError> {
    for source in [
        include_str!("../../../../vectors/positive/cbeff_face_single.hex"),
        include_str!("../../../../vectors/positive/cbeff_finger_empty_issuer.hex"),
        include_str!("../../../../vectors/positive/cbeff_face_constructed.hex"),
    ] {
        let wire = hex::decode(source.trim()).map_err(|_| Reason::Structure)?;
        let group = BiometricDataGroup::parse(&wire)?;
        assert_eq!(group.encode_normalized()?.as_slice(), wire);
    }
    let empty = BiometricDataGroup::new(BiometricKind::Finger, &[], Some(&[1, 2, 3]))?;
    assert_eq!(
        empty.raw(),
        [0x63, 11, 0x7f, 0x61, 3, 2, 1, 0, 0x53, 3, 1, 2, 3]
    );
    let record = BiometricTemplate::new(
        BiometricKind::Face,
        &[0x87, 2, 1, 1, 0x88, 2, 0, 8],
        BiometricEncoding::Iso19794,
        b"x",
    )?;
    assert_eq!(
        record.raw(),
        [
            0x7f, 0x60, 14, 0xa1, 8, 0x87, 2, 1, 1, 0x88, 2, 0, 8, 0x5f, 0x2e, 1, b'x'
        ]
    );
    let group = BiometricGroup::new(BiometricKind::Face, &[record])?;
    assert_eq!(group.view()?.templates().len(), 1);
    Ok(())
}
#[test]
fn count_order_width_and_complete_consumption_are_mandatory() -> Result<(), DataGroupValidationError>
{
    let record = template(&header(BiometricFormat::Face19794)?, 0x5f2e, b"x")?;
    for count in [&[][..], &[0, 1][..]] {
        assert_eq!(
            BiometricGroupView::parse(
                &group(count, std::slice::from_ref(&record))?,
                BiometricKind::Face
            )
            .err(),
            Some(Reason::CountLength.into())
        );
    }
    for records in [vec![], vec![record.clone(), record.clone()]] {
        assert_eq!(
            BiometricGroupView::parse(&group(&[1], &records)?, BiometricKind::Face).err(),
            Some(Reason::CountMismatch.into())
        );
    }
    let swapped = tlv(0x7f61, &[record.clone(), tlv(2, &[1])?].concat())?;
    assert_eq!(
        BiometricGroupView::parse(&swapped, BiometricKind::Face).err(),
        Some(Reason::Structure.into())
    );
    let substituted = group(&[1], &[tlv(2, &[1])?])?;
    assert_eq!(
        BiometricGroupView::parse(&substituted, BiometricKind::Face).err(),
        Some(Reason::Structure.into())
    );
    let mut trailing = group(&[1], &[record])?;
    trailing.push(0);
    assert!(matches!(
        BiometricGroupView::parse(&trailing, BiometricKind::Face),
        Err(DataGroupValidationError::BerTlv(_))
    ));
    Ok(())
}
#[test]
fn template_requires_header_then_exactly_one_bdb() -> Result<(), DataGroupValidationError> {
    let h = tlv(0xa1, &header(BiometricFormat::Face19794)?)?;
    let block = tlv(0x5f2e, b"x")?;
    for body in [
        [block.clone(), h.clone()].concat(),
        [tlv(6, &[42])?, h.clone(), block.clone()].concat(),
        [
            tlv(0xa2, &header(BiometricFormat::Face19794)?)?,
            block.clone(),
        ]
        .concat(),
    ] {
        assert_eq!(
            BiometricTemplateView::parse(&tlv(0x7f60, &body)?, BiometricKind::Face).err(),
            Some(Reason::HeaderTemplate.into())
        );
    }
    for body in [
        [h.clone(), block.clone(), block].concat(),
        [h, tlv(0xa1, &[])?, tlv(0x5f2e, b"x")?].concat(),
    ] {
        assert!(BiometricTemplateView::parse(&tlv(0x7f60, &body)?, BiometricKind::Face).is_err());
    }
    Ok(())
}
#[test]
fn each_format_requires_its_tag_wrapper_and_application_object()
-> Result<(), DataGroupValidationError> {
    for format in [
        BiometricFormat::Face19794,
        BiometricFormat::Finger19794,
        BiometricFormat::Iris19794,
        BiometricFormat::Face39794,
        BiometricFormat::Finger39794,
        BiometricFormat::Iris39794,
    ] {
        let data = match format.application_tag() {
            Some(tag) => tlv(tag, &tlv(0x80, &[3])?)?,
            None => b"opaque".to_vec(),
        };
        let record =
            BiometricTemplate::new(format.kind(), &header(format)?, format.encoding(), &data)?;
        assert_eq!(record.view()?.data(), data);
        let wrong = if format.encoding() == BiometricEncoding::Iso19794 {
            0x7f2e
        } else {
            0x5f2e
        };
        assert_eq!(
            BiometricTemplateView::parse(&template(&header(format)?, wrong, &data)?, format.kind())
                .err(),
            Some(Reason::EncodingMismatch.into())
        );
    }
    for data in [
        tlv(0x65, &[])?,
        tlv(0xa1, &tlv(0x64, &[])?)?,
        tlv(0xa2, &tlv(0x65, &[])?)?,
        tlv(0xa1, &[0x65, 0, 0])?,
        vec![0xa1, 1, 0x65, 0],
    ] {
        let raw = template(&header(BiometricFormat::Face39794)?, 0x7f2e, &data)?;
        assert_eq!(
            BiometricTemplateView::parse(&raw, BiometricKind::Face).err(),
            Some(Reason::DataBlockWrapper.into())
        );
    }
    let non_der = tlv(0xa1, &tlv(0x65, &[2, 2, 0, 1])?)?;
    assert!(matches!(
        BiometricTemplateView::parse(
            &template(&header(BiometricFormat::Face39794)?, 0x7f2e, &non_der)?,
            BiometricKind::Face
        ),
        Err(DataGroupValidationError::BerTlv(_))
    ));
    Ok(())
}
#[test]
fn mixed_encodings_retain_each_record_dispatch_and_encoding() -> Result<(), DataGroupValidationError>
{
    let old = BiometricTemplate::new(
        BiometricKind::Face,
        &header(BiometricFormat::Face19794)?,
        BiometricEncoding::Iso19794,
        b"x",
    )?;
    let new = BiometricTemplate::new(
        BiometricKind::Face,
        &header(BiometricFormat::Face39794)?,
        BiometricEncoding::Iso39794,
        &tlv(0x65, &[])?,
    )?;
    let group = BiometricGroup::new(BiometricKind::Face, &[old, new])?;
    let view = group.view()?;
    assert_eq!(view.templates()[0].encoding(), BiometricEncoding::Iso19794);
    assert_eq!(view.templates()[1].encoding(), BiometricEncoding::Iso39794);
    assert_eq!(group.encode_normalized()?.as_slice(), group.raw());
    Ok(())
}
#[test]
fn issuer_data_belongs_only_after_an_empty_finger_or_iris_group()
-> Result<(), DataGroupValidationError> {
    for kind in [BiometricKind::Finger, BiometricKind::Iris] {
        for data in [None, Some(&[][..]), Some(&[0, 1][..])] {
            let encoded = BiometricDataGroup::new(kind, &[], data)?;
            assert_eq!(encoded.view()?.issuer_data(), data);
        }
        let bad = tlv(kind.data_group_tag(), &group(&[0], &[tlv(0x53, b"x")?])?)?;
        assert_eq!(
            BiometricDataGroupView::parse(&bad).err(),
            Some(Reason::CountMismatch.into())
        );
        let bad = tlv(
            kind.data_group_tag(),
            &[group(&[0], &[])?, tlv(0x73, b"x")?].concat(),
        )?;
        assert_eq!(
            BiometricDataGroupView::parse(&bad).err(),
            Some(Reason::DiscretionaryPlacement.into())
        );
    }
    let record = BiometricTemplate::new(
        BiometricKind::Face,
        &header(BiometricFormat::Face19794)?,
        BiometricEncoding::Iso19794,
        b"x",
    )?;
    assert_eq!(
        BiometricDataGroup::new(BiometricKind::Face, &[record], Some(b"x")).err(),
        Some(Reason::DiscretionaryPlacement.into())
    );
    Ok(())
}
#[test]
fn protected_templates_never_become_unverified_plaintext_records()
-> Result<(), DataGroupValidationError> {
    for tag in [0x81, 0x85, 0x8e, 0x9e] {
        let wire = tlv(0x7f60, &tlv(0x7d, &tlv(tag, b"opaque")?)?)?;
        assert_eq!(
            BiometricTemplateView::parse(&wire, BiometricKind::Face).err(),
            Some(Reason::ProtectedTemplate.into())
        );
    }
    for body in [vec![], tlv(0x81, &[])?, tlv(0x84, b"x")?] {
        assert_eq!(
            BiometricTemplateView::parse(&tlv(0x7f60, &tlv(0x7d, &body)?)?, BiometricKind::Face)
                .err(),
            Some(Reason::ProtectedStructure.into())
        );
    }
    Ok(())
}
#[test]
fn byte_budgets_cover_parse_and_construction_before_copying() -> Result<(), DataGroupValidationError>
{
    let h = header(BiometricFormat::Finger19794)?;
    let image = BiometricTemplate::new(
        BiometricKind::Finger,
        &h,
        BiometricEncoding::Iso19794,
        &vec![0; MAX_BIOMETRIC_BLOCK_BYTES],
    )?;
    let group = BiometricGroup::new(
        BiometricKind::Finger,
        &[image.clone(), image.clone(), image.clone()],
    )?;
    assert_eq!(
        group
            .view()?
            .templates()
            .iter()
            .map(|r| r.data().len())
            .sum::<usize>(),
        MAX_AGGREGATE_BIOMETRIC_BYTES
    );
    assert_eq!(
        BiometricGroup::new(
            BiometricKind::Finger,
            &[image.clone(), image.clone(), image.clone(), image]
        )
        .err(),
        Some(Reason::AggregateTooLarge.into())
    );
    assert_eq!(
        BiometricTemplate::new(
            BiometricKind::Finger,
            &h,
            BiometricEncoding::Iso19794,
            &vec![
                0;
                MAX_BIOMETRIC_BLOCK_BYTES
                    .checked_add(1)
                    .ok_or(Reason::ArithmeticOverflow)?
            ]
        )
        .err(),
        Some(Reason::DataBlockTooLarge.into())
    );
    assert_eq!(
        BiometricDataGroup::parse(&vec![
            0;
            MAX_BIOMETRIC_CONTAINER_BYTES
                .checked_add(1)
                .ok_or(Reason::ArithmeticOverflow)?
        ])
        .err(),
        Some(Reason::ContainerTooLarge.into())
    );
    assert_eq!(
        BiometricDataGroup::new(
            BiometricKind::Iris,
            &[],
            Some(&vec![
                0;
                MAX_ISSUER_DATA_BYTES
                    .checked_add(1)
                    .ok_or(Reason::ArithmeticOverflow)?
            ])
        )
        .err(),
        Some(Reason::DiscretionaryTooLarge.into())
    );
    Ok(())
}
#[test]
fn received_bytes_clones_and_truncations_have_explicit_ownership()
-> Result<(), DataGroupValidationError> {
    fn owner<T: zeroize::ZeroizeOnDrop>() {}
    owner::<BiometricTemplate>();
    owner::<BiometricGroup>();
    owner::<BiometricDataGroup>();
    let record = BiometricTemplate::new(
        BiometricKind::Face,
        &header(BiometricFormat::Face19794)?,
        BiometricEncoding::Iso19794,
        b"private-image",
    )?;
    let group = BiometricDataGroup::new(BiometricKind::Face, &[record], None)?;
    for length in 0..group.raw().len() {
        assert!(BiometricDataGroupView::parse(&group.raw()[..length]).is_err());
    }
    let cloned = group.clone();
    assert_ne!(cloned.raw().as_ptr(), group.raw().as_ptr());
    assert_eq!(cloned.encode_lds()?.as_slice(), group.raw());
    assert!(!format!("{cloned:?}").contains("private-image"));
    assert!(!format!("{:?}", cloned.view()?).contains("private-image"));
    Ok(())
}
