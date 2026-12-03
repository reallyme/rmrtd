// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest::prelude::{any, proptest};
use rmrtd_crypto::primitives::{
    EcdsaSignatureView, PaddingBlock, PrimitiveErrorReason as Reason, UncompressedPointView,
    UnsignedIntegerView, align_unsigned, encode_uncompressed_point, pad_method2, partition,
    unpad_method2,
};
fn order() -> Result<Vec<u8>, Reason> {
    hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
        .map_err(|_| Reason::Der)
}
#[test]
fn fixed_width_integers_preserve_zeros_and_reject_overflow() -> Result<(), Reason> {
    let value = UnsignedIntegerView::from_octets(&[0, 0, 1, 128])?;
    assert_eq!(value.significant(), &[1, 128]);
    assert_eq!(value.bit_length()?, 9);
    assert_eq!(value.to_fixed(4)?.as_slice(), &[0, 0, 1, 128]);
    assert_eq!(value.to_fixed(1).err(), Some(Reason::Width));
    assert_eq!(
        UnsignedIntegerView::from_range(&[], usize::MAX, 1).err(),
        Some(Reason::Arithmetic)
    );
    assert_eq!(
        UnsignedIntegerView::from_range(&[1], 1, 1).err(),
        Some(Reason::Length)
    );
    assert!(rmrtd_crypto::primitives::trim_leading_zeroes(&[0]).is_empty());
    let zero = UnsignedIntegerView::from_octets(&[])?;
    assert!(zero.is_zero());
    assert_eq!(zero.to_minimal()?.as_slice(), &[0]);
    assert!(zero.to_fixed(0)?.is_empty());
    assert_eq!(align_unsigned(&[0, 1], 0).err(), Some(Reason::Width));
    assert_eq!(align_unsigned(&[], usize::MAX).err(), Some(Reason::Size));
    Ok(())
}
#[test]
fn borrowed_partition_has_explicit_empty_and_boundary_behavior() -> Result<(), Reason> {
    assert_eq!(
        partition(b"abcde", 2)?,
        vec![&b"ab"[..], &b"cd"[..], &b"e"[..]]
    );
    assert!(partition(&[], 1)?.is_empty());
    assert_eq!(partition(b"abc", usize::MAX)?, vec![&b"abc"[..]]);
    assert_eq!(partition(b"a", 0), Err(Reason::Length));
    assert_eq!(partition(&[0; 4097], 1), Err(Reason::Size));
    Ok(())
}
#[test]
fn padding_has_literal_full_block_and_invalid_input_cases() -> Result<(), Reason> {
    assert_eq!(
        pad_method2(b"abc", PaddingBlock::Des8)?.as_slice(),
        &[97, 98, 99, 128, 0, 0, 0, 0]
    );
    assert_eq!(pad_method2(&[0; 8], PaddingBlock::Des8)?.len(), 16);
    assert_eq!(pad_method2(&[], PaddingBlock::Aes16)?.len(), 16);
    assert!(unpad_method2(&[128, 0, 0, 0, 0, 0, 0, 0], PaddingBlock::Des8)?.is_empty());
    assert_eq!(
        unpad_method2(&[0; 8], PaddingBlock::Des8),
        Err(Reason::Padding)
    );
    assert_eq!(
        unpad_method2(&[1; 8], PaddingBlock::Des8),
        Err(Reason::Padding)
    );
    assert_eq!(unpad_method2(&[], PaddingBlock::Des8), Err(Reason::Length));
    assert_eq!(
        unpad_method2(&[128], PaddingBlock::Des8),
        Err(Reason::Length)
    );
    Ok(())
}
#[test]
fn ecdsa_der_and_plain_encodings_match_original_literal() -> Result<(), Reason> {
    let order = order()?;
    let der = [48, 7, 2, 1, 1, 2, 2, 0, 128];
    let view = EcdsaSignatureView::from_der(&der, &order)?;
    assert_eq!(view.r(), &[1]);
    assert_eq!(view.s(), &[128]);
    let raw = view.to_raw(&order)?;
    assert_eq!(raw.len(), 64);
    assert_eq!(raw[31], 1);
    assert_eq!(raw[63], 128);
    assert_eq!(
        EcdsaSignatureView::from_raw(&raw, &order)?
            .to_der()?
            .as_slice(),
        der
    );
    Ok(())
}
#[test]
fn ecdsa_rejects_malleable_framing_and_out_of_range_scalars() -> Result<(), Reason> {
    let order = order()?;
    for raw in [
        &[48, 6, 2, 1, 0, 2, 1, 1][..],
        &[48, 6, 2, 1, 255, 2, 1, 1],
        &[48, 7, 2, 2, 0, 1, 2, 1, 1],
        &[48, 9, 2, 1, 1, 2, 1, 1, 2, 1, 1],
        &[48, 6, 2, 1, 1, 2, 1, 1, 0],
    ] {
        assert!(EcdsaSignatureView::from_der(raw, &order).is_err());
    }
    let mut raw = [0; 64];
    raw[..32].copy_from_slice(&order);
    raw[63] = 1;
    assert_eq!(
        EcdsaSignatureView::from_raw(&raw, &order).err(),
        Some(Reason::Scalar)
    );
    for length in [0, 1, 2, 63, 65, 128] {
        assert_eq!(
            EcdsaSignatureView::from_raw(&vec![1; length], &order).err(),
            Some(Reason::Length)
        );
    }
    Ok(())
}
#[test]
fn point_encoding_is_exact_and_field_bound_before_arithmetic() -> Result<(), Reason> {
    let point = [4, 0, 1, 0, 2];
    assert_eq!(
        encode_uncompressed_point(&[1], &[2], &[1, 1])?.as_slice(),
        point
    );
    assert_eq!(
        encode_uncompressed_point(&[1, 0, 0], &[2], &[1, 1]).err(),
        Some(Reason::Width)
    );
    assert_eq!(
        encode_uncompressed_point(&[1, 1], &[2], &[1, 1]).err(),
        Some(Reason::Point)
    );
    let parsed = UncompressedPointView::parse(&point, &[1, 1])?;
    assert_eq!(parsed.x(), &[0, 1]);
    assert_eq!(parsed.y(), &[0, 2]);
    for raw in [&[4, 0, 1, 0, 2, 0][..], &[0], &[2, 1, 2], &[4, 1, 1, 0, 2]] {
        assert_eq!(
            UncompressedPointView::parse(raw, &[1, 1]).err(),
            Some(Reason::Point)
        );
    }
    Ok(())
}
proptest! {
 #[test]
 fn arbitrary_encoding_inputs_cannot_panic(raw in proptest::collection::vec(any::<u8>(),0..2048)) {
    let order=[255;32];let _=EcdsaSignatureView::from_der(&raw,&order);let _=EcdsaSignatureView::from_raw(&raw,&order);let _=UncompressedPointView::parse(&raw,&[255;32]);let _=rmrtd_crypto::primitives::PublicKeyInfoView::parse(&raw);
 }
}
