// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::dg::dg4::{Dg4View, validate_dg4};
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;
use rmrtd_core::models::iris_record::{IrisCoordinates, IrisRecord, IrisRecordView};
use zeroize::Zeroizing;
fn positive() -> bool {
    let raw = include_bytes!("../../../vectors/iris_record/single_iir.bin");
    let group = include_bytes!("../../../vectors/iris_record/two_eye_dg4.bin");
    matches!((IrisRecord::parse(raw,IrisCoordinates::Rectilinear),validate_dg4(group)),(Ok(a),Ok(b))if matches!((a.view(),b.view()),(Ok(a),Ok(b))if a.eyes().len()==1 && b.records().len()==2))
}
fuzz_target!(|input: &[u8]| {
    if input.len() > 8193 {
        return;
    }
    static VALID: std::sync::Once = std::sync::Once::new();
    VALID.call_once(|| assert!(positive()));
    for coordinates in [IrisCoordinates::Rectilinear, IrisCoordinates::Polar] {
        if let Ok(record) = IrisRecordView::parse(input, coordinates) {
            for eye in record.eyes() {
                for image in eye.images() {
                    let _ = image.inspect(record.header(), ImageInspectionPolicy::default());
                }
            }
            let _ = record.cbeff_subtype();
        }
    }
    let _ = Dg4View::parse(input);
    let mut mutated =
        Zeroizing::new(include_bytes!("../../../vectors/iris_record/single_iir.bin").to_vec());
    if let Some(first) = input.first() {
        let offset = usize::from(*first) % mutated.len();
        let source = input.get(1..).unwrap_or(&[]);
        let Some(remaining) = mutated.len().checked_sub(offset) else {
            return;
        };
        let length = source.len().min(remaining);
        if let (Some(dest), Some(source)) = (
            offset
                .checked_add(length)
                .and_then(|end| mutated.get_mut(offset..end)),
            source.get(..length),
        ) {
            dest.copy_from_slice(source);
        }
        let _ = IrisRecordView::parse(&mutated, IrisCoordinates::Rectilinear);
    }
});
