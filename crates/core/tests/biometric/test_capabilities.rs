// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{header, tlv};
use rmrtd_core::dg::biometric::{
    BiometricDataBlockDecoder, BiometricDataBlockEncoder, BiometricDataGroup,
    BiometricDataGroupView, BiometricEncoding, BiometricFormat, BiometricGroup, BiometricGroupView,
    BiometricKind, BiometricTemplate, BiometricTemplateView, DecodedBiometricBlock,
};
use rmrtd_core::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
use rmrtd_core::memory::SensitiveBytes;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
struct Decoded {
    bytes: SensitiveBytes,
    drops: Rc<Cell<usize>>,
}
impl zeroize::ZeroizeOnDrop for Decoded {}
impl Drop for Decoded {
    fn drop(&mut self) {
        self.bytes.clear();
        if let Some(next) = self.drops.get().checked_add(1) {
            self.drops.set(next);
        }
    }
}
enum Consumption {
    Exact,
    Under,
    Over,
}
struct Decoder {
    consumption: Consumption,
    fail_second: bool,
    indices: RefCell<Vec<u8>>,
    drops: Rc<Cell<usize>>,
}
impl BiometricDataBlockDecoder for Decoder {
    type Output = Decoded;
    fn decode(
        &self,
        record: &BiometricTemplateView<'_>,
        index: u8,
    ) -> Result<DecodedBiometricBlock<Decoded>, Reason> {
        self.indices.borrow_mut().push(index);
        if self.fail_second && index == 1 {
            return Err(Reason::DecoderRejected);
        }
        let consumed = match self.consumption {
            Consumption::Exact => record.data().len(),
            Consumption::Under => record
                .data()
                .len()
                .checked_sub(1)
                .ok_or(Reason::ArithmeticOverflow)?,
            Consumption::Over => record
                .data()
                .len()
                .checked_add(1)
                .ok_or(Reason::ArithmeticOverflow)?,
        };
        Ok(DecodedBiometricBlock::new(
            Decoded {
                bytes: SensitiveBytes::from_vec(record.data().to_vec()),
                drops: Rc::clone(&self.drops),
            },
            consumed,
        ))
    }
}
#[test]
fn decoder_is_bounded_indexed_and_requires_complete_consumption()
-> Result<(), DataGroupValidationError> {
    let record = BiometricTemplate::new(
        BiometricKind::Face,
        &header(BiometricFormat::Face19794)?,
        BiometricEncoding::Iso19794,
        b"image",
    )?;
    let group = BiometricGroup::new(BiometricKind::Face, &[record.clone(), record])?;
    let drops = Rc::new(Cell::new(0));
    let decoder = Decoder {
        consumption: Consumption::Exact,
        fail_second: false,
        indices: RefCell::new(vec![]),
        drops: Rc::clone(&drops),
    };
    let output = group.view()?.decode_with(&decoder)?;
    assert_eq!(*decoder.indices.borrow(), [0, 1]);
    assert_eq!(output[0].bytes.as_slice(), b"image");
    drop(output);
    assert_eq!(drops.get(), 2);
    let bad = Decoder {
        consumption: Consumption::Over,
        fail_second: false,
        indices: RefCell::new(vec![]),
        drops: Rc::clone(&drops),
    };
    assert_eq!(
        group.view()?.decode_with(&bad).err(),
        Some(Reason::DecoderConsumption)
    );
    assert_eq!(drops.get(), 3);
    let under = Decoder {
        consumption: Consumption::Under,
        fail_second: false,
        indices: RefCell::new(vec![]),
        drops: Rc::clone(&drops),
    };
    assert_eq!(
        group.view()?.decode_with(&under).err(),
        Some(Reason::DecoderConsumption)
    );
    assert_eq!(drops.get(), 4);
    let fail = Decoder {
        consumption: Consumption::Exact,
        fail_second: true,
        indices: RefCell::new(vec![]),
        drops: Rc::clone(&drops),
    };
    assert_eq!(
        group.view()?.decode_with(&fail).err(),
        Some(Reason::DecoderRejected)
    );
    assert_eq!(drops.get(), 5);
    Ok(())
}
struct Encoder {
    format: BiometricFormat,
}
impl BiometricDataBlockEncoder<[u8]> for Encoder {
    fn format(&self) -> BiometricFormat {
        self.format
    }
    fn encode(&self, value: &[u8]) -> Result<SensitiveBytes, Reason> {
        Ok(SensitiveBytes::from_vec(value.to_vec()))
    }
}
#[test]
fn encoder_format_must_agree_with_the_validated_header() -> Result<(), DataGroupValidationError> {
    let encoder = Encoder {
        format: BiometricFormat::Face39794,
    };
    let data = tlv(0x65, &tlv(0x80, &[3])?)?;
    let record = BiometricTemplate::encode_with(
        &header(BiometricFormat::Face39794)?,
        data.as_slice(),
        &encoder,
    )?;
    assert_eq!(record.view()?.data(), data);
    assert_eq!(
        BiometricTemplate::encode_with(
            &header(BiometricFormat::Face19794)?,
            data.as_slice(),
            &encoder
        )
        .err(),
        Some(Reason::EncodingMismatch.into())
    );
    Ok(())
}
#[test]
fn normalized_headers_are_sorted_while_received_hash_input_is_preserved()
-> Result<(), DataGroupValidationError> {
    let unsorted = [tlv(0x88, &[0, 8])?, tlv(0x87, &[1, 1])?].concat();
    let wire = super::support::template(&unsorted, 0x5f2e, b"x")?;
    let record = BiometricTemplate::parse(&wire, BiometricKind::Face)?;
    assert_eq!(record.raw(), wire);
    let normal = record.encode_normalized()?;
    assert_ne!(normal.as_slice(), wire);
    assert_eq!(
        BiometricTemplateView::parse(&normal, BiometricKind::Face)?.data(),
        b"x"
    );
    Ok(())
}
#[test]
fn iris_container_and_semantic_dg4_are_separate_validation_stages()
-> Result<(), DataGroupValidationError> {
    let kind = BiometricKind::Iris;
    let empty = BiometricDataGroup::new(kind, &[], None)?;
    assert!(empty.view()?.group().templates().is_empty());
    assert!(matches!(
        rmrtd_core::parse_data_group(empty.raw())?.result,
        rmrtd_core::DataGroupValidationResult::Dg4(_)
    ));
    let opaque = BiometricTemplate::new(
        kind,
        &header(BiometricFormat::Iris19794)?,
        BiometricEncoding::Iso19794,
        b"opaque",
    )?;
    let group = BiometricDataGroup::new(kind, &[opaque], None)?;
    assert_eq!(group.view()?.group().templates().len(), 1);
    assert_eq!(
        rmrtd_core::parse_data_group(group.raw()).err(),
        Some(DataGroupValidationError::Iris(
            rmrtd_core::errors::IrisErrorReason::Truncated
        ))
    );
    Ok(())
}
proptest::proptest! {
    #[test]
    fn hostile_container_inputs_never_fabricate_a_valid_unbounded_view(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)) {
        let _=BiometricDataGroupView::parse(&data);
        for kind in [BiometricKind::Face,BiometricKind::Finger,BiometricKind::Iris] {let _=BiometricGroupView::parse(&data,kind);let _=BiometricTemplateView::parse(&data,kind);}
    }
    #[test]
    fn synthetic_opaque_payloads_have_independent_protected_owners(data in proptest::collection::vec(proptest::prelude::any::<u8>(),1..512)) {
        let record=BiometricTemplate::new(BiometricKind::Face,&[0x87,2,1,1,0x88,2,0,8],BiometricEncoding::Iso19794,&data);
        proptest::prop_assert!(record.is_ok());
        if let Ok(record)=record {let view=record.view();proptest::prop_assert!(view.is_ok());if let Ok(view)=view{proptest::prop_assert_eq!(view.data(),data.as_slice());proptest::prop_assert_ne!(view.data().as_ptr(),data.as_ptr());}}
    }
}
