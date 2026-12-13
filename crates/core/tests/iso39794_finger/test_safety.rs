// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::ModernFingerErrorReason as R;
use rmrtd_core::models::iso39794_finger::{
    FingerBlock, FingerBlockKind as K, FingerBlockView, MAX_MODERN_FINGER_BYTES,
};
#[test]
fn protected_owners_views_fields_and_codes_are_erasing_and_redacted() -> TestResult {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    clears::<FingerBlock>();
    clears::<FingerBlockView<'_>>();
    clears::<rmrtd_core::models::iso39794_finger::FingerNode<'_>>();
    clears::<rmrtd_core::models::iso39794_finger::FingerCodeView<'_>>();
    clears::<rmrtd_core::models::iso39794_finger::FingerValue<'_>>();
    let raw = include_bytes!("../../../../vectors/iso39794_finger/full.der");
    let o = FingerBlock::parse(K::Data, raw)?;
    let encoded = o.encode_lds()?;
    assert_ne!(encoded.as_ptr(), o.raw().as_ptr());
    assert_eq!(encoded.as_slice(), raw);
    assert_eq!(format!("{o:?}"), "FingerBlock([REDACTED])");
    let v = o.view()?;
    assert_eq!(format!("{v:?}"), "FingerBlockView([REDACTED])");
    assert_eq!(format!("{:?}", v.root()), "FingerNode([REDACTED])");
    let images = v.images()?;
    assert_eq!(
        format!("{:?}", images[0]),
        "ModernFingerImageView([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", images[0].position()),
        "FingerCodeView([REDACTED])"
    );
    drop(images);
    drop(v);
    drop(o);
    assert_eq!(encoded.as_slice(), raw);
    Ok(())
}
#[test]
fn byte_budget_precedes_parsing_allocation_and_construction() -> TestResult {
    let raw = vec![
        0u8;
        MAX_MODERN_FINGER_BYTES
            .checked_add(1)
            .ok_or(TestError::Fixture)?
    ];
    assert_eq!(FingerBlock::parse(K::Data, &raw).err(), Some(R::TooLarge));
    assert_eq!(
        FingerBlock::new(K::Data, &[&raw]).err(),
        Some(rmrtd_core::errors::CommonBiometricErrorReason::TooLarge.into())
    );
    Ok(())
}
#[test]
fn every_full_record_prefix_and_suffix_fails_exact_consumption() {
    let raw = include_bytes!("../../../../vectors/iso39794_finger/full.der");
    for end in 0..raw.len() {
        assert!(FingerBlockView::parse(K::Data, &raw[..end]).is_err());
    }
    let mut raw = raw.to_vec();
    raw.push(0);
    assert!(FingerBlockView::parse(K::Data, &raw).is_err());
}
proptest::proptest! {
    #[test]
    fn bounded_malicious_input_never_panics(raw in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8193)) {
        for kind in [K::Data,K::Segment,K::Representation,K::Annotation,K::Sampling] { let _=FingerBlockView::parse(kind,&raw); }
    }
}
