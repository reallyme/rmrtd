// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{TestResult, hex};
use rmrtd_core::card_io::{
    CardErrorReason as R, CardFile, CardScope, CardStatus, FileAddressing as A, FileExtent,
    ReadBinaryPlan,
};
#[test]
fn b0_b1_sfi_and_minimal_offsets_have_literal_standard_encodings() -> TestResult {
    let target = CardFile::new(
        CardScope::Emrtd,
        0x101,
        Some(1),
        FileExtent::Fixed { length: 16_777_216 },
    )?;
    for (offset, addressing, requested, wanted) in [
        (0, A::ShortIdentifier, 8, "00b0810008"),
        (255, A::ShortIdentifier, 8, "00b081ff08"),
        (256, A::ShortIdentifier, 8, "00b0010008"),
        (32767, A::FileIdentifier, 8, "00b07fff01"),
        (32768, A::FileIdentifier, 8, "00b1000004540280000a"),
        (65536, A::FileIdentifier, 128, "00b1000005540301000083"),
        (16_777_215, A::FileIdentifier, 8, "00b10000055403ffffff03"),
    ] {
        let plan = ReadBinaryPlan::new(target, addressing, offset, 16_777_216, requested, 256)?;
        assert_eq!(plan.command()?.encoded()?.as_slice(), hex(wanted)?);
    }
    Ok(())
}
#[test]
fn discretionary_object_length_and_full_consumption_are_required() -> TestResult {
    let target = CardFile::cvca(0x11c, Some(28))?;
    let plan = ReadBinaryPlan::new(target, A::FileIdentifier, 32768, 65536, 8, 256)?;
    assert_eq!(
        plan.response_data(CardStatus::new(0x6282), &[0x53, 2, 0xaa, 0xbb])?,
        &[0xaa, 0xbb]
    );
    assert_eq!(
        plan.response_data(CardStatus::new(0x9000), &[0x53, 0x81, 1, 1])?,
        &[1]
    );
    for invalid in [
        &[][..],
        &[0x53][..],
        &[0x53, 2, 1][..],
        &[0x53, 0, 0][..],
        &[0x54, 1, 1][..],
    ] {
        assert_eq!(
            plan.response_data(CardStatus::new(0x9000), invalid),
            Err(R::Structure)
        );
    }
    assert_eq!(
        plan.response_data(CardStatus::new(0x6982), &[]),
        Err(R::AccessDenied)
    );
    assert_eq!(
        ReadBinaryPlan::new(target, A::FileIdentifier, usize::MAX, 65536, 1, 256)
            .err()
            .map(|_| ()),
        Some(())
    );
    Ok(())
}

#[test]
fn discretionary_object_long_lengths_are_bounded_and_complete() -> TestResult {
    let target = CardFile::cvca(0x11c, Some(28))?;
    let plan = ReadBinaryPlan::new(target, A::FileIdentifier, 32768, 65536, 253, 256)?;
    for length in [0u8, 1, 127, 128, 253] {
        let header = if length < 128 {
            vec![0x53, length]
        } else {
            vec![0x53, 0x81, length]
        };
        let mut encoded = header;
        encoded.extend(std::iter::repeat_n(0xa5, usize::from(length)));
        assert_eq!(
            plan.response_data(CardStatus::new(0x9000), &encoded)?,
            vec![0xa5; usize::from(length)]
        );
    }
    assert!(
        plan.response_data(CardStatus::new(0x9000), &hex("538100")?)?
            .is_empty()
    );
    for invalid in [
        "53800000",
        "53817f",
        "53820080",
        "53828000",
        "5383010000",
        "53847fffffff",
        "538480000000",
        "5384ffffffff",
        "53850100000000",
        "53ff",
        "53820100",
        "53010000",
    ] {
        assert_eq!(
            plan.response_data(CardStatus::new(0x9000), &hex(invalid)?),
            Err(R::Structure),
            "{invalid}"
        );
    }
    let mut oversized = vec![0x53, 0x81, 254];
    oversized.extend(std::iter::repeat_n(0xa5, 254));
    assert_eq!(
        plan.response_data(CardStatus::new(0x9000), &oversized),
        Err(R::Bounds)
    );
    Ok(())
}
