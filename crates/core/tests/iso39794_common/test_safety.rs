// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult};
use rmrtd_core::errors::CommonBiometricErrorReason as R;
use rmrtd_core::models::iso39794_common::{
    BlockKind, CommonBlock, CommonBlockView, CommonData, CommonProfile, MAX_COMMON_BYTES,
};
#[test]
fn resource_limits_apply_before_evidence_ownership() -> TestResult {
    let raw = vec![0; MAX_COMMON_BYTES.checked_add(1).ok_or(TestError::Fixture)?];
    assert_eq!(
        CommonBlock::parse(BlockKind::Version, &raw, CommonProfile::Iso).err(),
        Some(R::TooLarge)
    );
    let field = vec![0; MAX_COMMON_BYTES];
    assert_eq!(
        CommonBlock::new(BlockKind::Version, &[&field], CommonProfile::Iso).err(),
        Some(R::TooLarge)
    );
    Ok(())
}
#[test]
fn failed_construction_leaves_inputs_and_owners_intact() -> TestResult {
    let fields = [0x80, 1, 3];
    let before = fields;
    assert_eq!(
        CommonBlock::new(BlockKind::Version, &[&fields], CommonProfile::Iso).err(),
        Some(R::MissingField)
    );
    assert_eq!(fields, before);
    Ok(())
}
#[test]
fn all_complete_pad_prefixes_and_suffixes_are_rejected() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iso39794_common/pad_emrtd.der");
    for n in 0..raw.len() {
        assert!(
            CommonBlockView::parse(BlockKind::PadData, &raw[..n], CommonProfile::Emrtd).is_err()
        );
    }
    let mut extra = raw.to_vec();
    extra.push(0);
    assert_eq!(
        CommonBlockView::parse(BlockKind::PadData, &extra, CommonProfile::Emrtd).err(),
        Some(R::Der)
    );
    Ok(())
}
#[test]
fn protected_owners_and_views_never_render_captured_data() -> TestResult {
    fn erases<T: zeroize::ZeroizeOnDrop>() {}
    erases::<CommonBlock>();
    let raw = include_bytes!("../../../../vectors/iso39794_common/pad_emrtd.der");
    let owned = CommonBlock::parse(BlockKind::PadData, raw, CommonProfile::Emrtd)?;
    let view = owned.view()?;
    for text in [
        format!("{owned:?}"),
        format!("{view:?}"),
        format!("{:?}", view.data()),
    ] {
        assert!(text.contains("[REDACTED]"));
        assert!(!text.contains("synthetic"));
    }
    let CommonData::PadData(p) = view.data() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(format!("{p:?}"), "PadMetadataView([REDACTED])");
    assert!(std::mem::size_of::<R>() <= 4);
    Ok(())
}
#[test]
fn encoding_owns_an_independent_erasing_copy() -> TestResult {
    use rmrtd_core::dg::encoding::LdsEncode;
    let raw = include_bytes!("../../../../vectors/iso39794_common/version.der");
    let owned = CommonBlock::parse(BlockKind::Version, raw, CommonProfile::Iso)?;
    let encoded = owned.encode_lds()?;
    assert_eq!(encoded.as_slice(), raw);
    assert_ne!(owned.raw().as_ptr(), encoded.as_ptr());
    Ok(())
}
