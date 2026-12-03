// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::models::iso39794_common::{
    BlockKind, ChoiceDomain, ChoiceEncoding, CommonBlock, CommonBlockView, CommonData,
    CommonProfile,
};
use zeroize::Zeroizing;
const KINDS: [BlockKind; 17] = [
    BlockKind::Version,
    BlockKind::Registry,
    BlockKind::DateTime,
    BlockKind::Quality,
    BlockKind::PadScore,
    BlockKind::ExtendedData,
    BlockKind::PadData,
    BlockKind::RegistryList,
    BlockKind::QualityList,
    BlockKind::PadScoreList,
    BlockKind::ExtendedDataList,
    BlockKind::PadDataList,
    BlockKind::Choice(ChoiceDomain::ScoringError),
    BlockKind::Choice(ChoiceDomain::PadDecision),
    BlockKind::Choice(ChoiceDomain::CaptureContext),
    BlockKind::Choice(ChoiceDomain::Supervision),
    BlockKind::Choice(ChoiceDomain::Criteria),
];
fn positive() -> bool {
    let raw = include_bytes!("../../../vectors/iso39794_common/pad_emrtd.der");
    matches!(CommonBlock::parse(BlockKind::PadData,raw,CommonProfile::Emrtd).and_then(|v|v.view().map(|view|matches!(view.data(),CommonData::PadData(p)if p.decision().and_then(|c|c.numeric_code())==Some(0)&&p.challenges().is_some()))),Ok(true))
}
fuzz_target!(|input: &[u8]| {
    if input.len() > 8193 {
        return;
    }
    static VALID: std::sync::Once = std::sync::Once::new();
    VALID.call_once(|| assert!(positive()));
    if let Some(first) = input.first() {
        let kind = KINDS[usize::from(*first) % KINDS.len()];
        let profile = if input.get(1).copied().unwrap_or(0) & 1 == 0 {
            CommonProfile::Iso
        } else {
            CommonProfile::Emrtd
        };
        let raw = input.get(2..).unwrap_or(&[]);
        let _ = CommonBlockView::parse(kind, raw, profile);
    }
    if let Some(value) = input.get(..4)
        && let Ok(value) = <[u8; 4]>::try_from(value)
    {
        let _ = CommonBlock::new_choice(
            ChoiceDomain::PadDecision,
            u32::from_be_bytes(value),
            ChoiceEncoding::Extension,
            &[],
            CommonProfile::Emrtd,
        );
    }
    let mut raw =
        Zeroizing::new(include_bytes!("../../../vectors/iso39794_common/pad_emrtd.der").to_vec());
    if let Some(first) = input.first() {
        let offset = usize::from(*first) % raw.len();
        let source = input.get(1..).unwrap_or(&[]);
        let Some(remaining) = raw.len().checked_sub(offset) else {
            return;
        };
        let n = source.len().min(remaining);
        if let (Some(dest), Some(source)) = (
            offset
                .checked_add(n)
                .and_then(|end| raw.get_mut(offset..end)),
            source.get(..n),
        ) {
            dest.copy_from_slice(source);
        }
        let _ = CommonBlockView::parse(BlockKind::PadData, &raw, CommonProfile::Emrtd);
    }
});
