// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{envelope, names, one};
use rmrtd_core::dg::additional_details::DetailTag;
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::dg::{dg11::validate_dg11, dg12::validate_dg12};
use rmrtd_core::errors::{DataGroupValidationError, DetailErrorReason};
use zeroize::ZeroizeOnDrop;
#[test]
fn binary_budgets_are_reachable_independently_of_text_limits()
-> Result<(), DataGroupValidationError> {
    let limit = 1024 * 1024_usize;
    for (root, tag) in [(0x6b, 0x5f16), (0x6c, 0x5f1d), (0x6c, 0x5f1e)] {
        let maximum = one(root, tag, &vec![0xab; limit])?;
        if root == 0x6b {
            validate_dg11(&maximum)?;
        } else {
            validate_dg12(&maximum)?;
        }
        let over = limit
            .checked_add(1)
            .ok_or(DetailErrorReason::ArithmeticOverflow)?;
        let wire = one(root, tag, &vec![0xab; over])?;
        let error = if root == 0x6b {
            validate_dg11(&wire).err()
        } else {
            validate_dg12(&wire).err()
        };
        assert_eq!(error, Some(DetailErrorReason::BinaryTooLarge.into()));
    }
    Ok(())
}
#[test]
fn oversized_payload_fails_before_tlv_interpretation() {
    let large = vec![0; 4 * 1024 * 1024 + 1];
    assert_eq!(
        validate_dg11(&large).err(),
        Some(DetailErrorReason::PayloadTooLarge.into())
    );
    assert_eq!(
        validate_dg12(&large).err(),
        Some(DetailErrorReason::PayloadTooLarge.into())
    );
}
#[test]
fn image_ownership_does_not_imply_decodability() -> Result<(), DataGroupValidationError> {
    let parsed = validate_dg12(&one(0x6c, 0x5f1d, &[0, 1, 255])?)?;
    let image = parsed
        .details()
        .image(DetailTag::FrontImage)
        .ok_or(DetailErrorReason::UnknownField)?;
    assert_eq!(image.bytes().as_slice(), [0, 1, 255]);
    fn protected<T: ZeroizeOnDrop>(_: &T) {}
    protected(image);
    protected(&parsed);
    protected(parsed.details());
    Ok(())
}
#[test]
fn sensitive_record_diagnostics_and_moved_projections_stay_protected()
-> Result<(), DataGroupValidationError> {
    let wire = envelope(
        0x6b,
        &[0x5f0f],
        &[(0xa0, names(0x5f0f, &[b"SYNTHETIC<<ALPHA"])?)],
    )?;
    let parsed = validate_dg11(&wire)?;
    assert!(!format!("{parsed:?} {:?}", parsed.details()).contains("SYNTHETIC"));
    let copy = parsed.clone();
    drop(parsed);
    assert_eq!(copy.encode_lds()?.as_slice(), wire);
    assert_eq!(copy.details().raw(), wire);
    Ok(())
}
