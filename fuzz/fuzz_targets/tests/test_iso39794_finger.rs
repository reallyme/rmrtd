// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::models::iso39794_common::ChoiceEncoding;
use rmrtd_core::models::iso39794_finger::{
    FingerBlock, FingerBlockKind as K, FingerBlockView, FingerCodeDomain as D,
};
use zeroize::Zeroizing;
const MAX_INPUT: usize = 8193;
const KINDS: [K; 18] = [
    K::Data,
    K::Representation,
    K::CaptureDevice,
    K::Sampling,
    K::Segmentation,
    K::Segment,
    K::Annotation,
    K::Coordinates2D,
    K::RepresentationList,
    K::SegmentationList,
    K::SegmentList,
    K::AnnotationList,
    K::CoordinateList,
    K::Enumeration(D::Position),
    K::Enumeration(D::Impression),
    K::Enumeration(D::ImageFormat),
    K::Enumeration(D::Technology),
    K::Enumeration(D::AnnotationReason),
];
fn positive() -> bool {
    let raw = include_bytes!("../../../vectors/iso39794_finger/full.der");
    matches!(
        FingerBlock::parse(K::Data, raw)
            .and_then(|o| o.view().and_then(|v| v.images().map(|i| i.len() == 1))),
        Ok(true)
    )
}
fuzz_target!(|input: &[u8]| {
    if input.len() > MAX_INPUT {
        return;
    }
    static POSITIVE: std::sync::Once = std::sync::Once::new();
    POSITIVE.call_once(|| assert!(positive()));
    if let Some(first) = input.first() {
        let k = KINDS[usize::from(*first) % KINDS.len()];
        let _ = FingerBlockView::parse(k, input.get(1..).unwrap_or(&[]));
    }
    if let Some(raw) = input.get(..4)
        && let Ok(raw) = <[u8; 4]>::try_from(raw)
    {
        let _ = FingerBlock::new_enumeration(
            D::Position,
            u32::from_be_bytes(raw),
            ChoiceEncoding::Extension,
            &[],
        );
    }
    let mut raw =
        Zeroizing::new(include_bytes!("../../../vectors/iso39794_finger/full.der").to_vec());
    if let Some(first) = input.first() {
        let at = usize::from(*first) % raw.len();
        let source = input.get(1..).unwrap_or(&[]);
        let Some(left) = raw.len().checked_sub(at) else {
            return;
        };
        let n = source.len().min(left);
        if let (Some(dest), Some(src)) = (
            at.checked_add(n).and_then(|end| raw.get_mut(at..end)),
            source.get(..n),
        ) {
            dest.copy_from_slice(src);
        }
        let _ = FingerBlockView::parse(K::Data, &raw);
    }
});
