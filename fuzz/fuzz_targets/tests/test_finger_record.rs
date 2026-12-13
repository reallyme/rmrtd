// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::dg::dg3::{Dg3View, validate_dg3};
use rmrtd_core::models::finger_record::{
    FingerCompression, FingerImageView, FingerRecord, FingerRecordView,
};
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;
use zeroize::Zeroizing;

fn positive() -> bool {
    let raw = include_bytes!("../../../vectors/finger_record/single_fir.bin");
    let group = include_bytes!("../../../vectors/finger_record/two_finger_dg3.bin");
    let record = FingerRecord::parse(raw);
    match (record, validate_dg3(group)) {
        (Ok(record), Ok(group)) => {
            matches!((record.view(),group.view()),(Ok(a),Ok(b))if a.images().len()==1&&b.records().len()==2)
        }
        _ => false,
    }
}
fuzz_target!(|input: &[u8]| {
    if input.len() > 8193 {
        return;
    }
    static VALID: std::sync::Once = std::sync::Once::new();
    VALID.call_once(|| assert!(positive()));
    if let Ok(record) = FingerRecordView::parse(input) {
        for image in record.images() {
            let _ = image.inspect(ImageInspectionPolicy::default());
        }
        let _ = record.cbeff_subtype_code();
    }
    let _ = Dg3View::parse(input);
    if let Some(first) = input.first()
        && let Ok(compression) = FingerCompression::try_from(first % 6)
    {
        let _ = FingerImageView::parse(input, compression, input.get(1).copied().unwrap_or(8));
    }
    let mut mutated =
        Zeroizing::new(include_bytes!("../../../vectors/finger_record/single_fir.bin").to_vec());
    if let Some(field) = input.first() {
        let offset = usize::from(*field) % mutated.len();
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
        let _ = FingerRecordView::parse(&mutated);
    }
});
