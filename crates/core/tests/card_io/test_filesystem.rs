// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{Control, Script, TestError, TestResult, hex};
use rmrtd_core::card_io::{
    CardCapabilities, CardConnection, CardErrorReason as R, CardFile, CardScope, FileAddressing,
    FileExtent,
};
use rmrtd_types::passport::DataGroupId;
#[test]
fn exact_file_discovery_caches_actual_bytes_and_sfi_selection_is_scoped() -> TestResult {
    let script = Script::pairs(&[
        ("00a4040c07a0000002471001", "9000"),
        ("00b0810008", "610a0001020304059000"),
        ("00b0810804", "060708099000"),
    ])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    assert_eq!(
        c.open_file(
            CardFile::data_group(DataGroupId::Dg1)?,
            16,
            FileAddressing::ShortIdentifier,
            &mut control
        )?,
        12
    );
    let mut out = [0; 12];
    assert_eq!(c.read_file(0, &mut out, &mut control)?, 12);
    assert_eq!(out, hex("610a00010203040506070809")?.as_slice());
    assert_eq!(c.read_file(0, &mut out, &mut control)?, 12);
    assert_eq!(record.borrow().commands.len(), 3);
    assert!(!record.borrow().wrong);
    assert_eq!(c.read_file(12, &mut out, &mut control)?, 0);
    c.close(&mut control)?;
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}

#[test]
fn a_failed_file_switch_cannot_expose_the_previously_cached_file() -> TestResult {
    for (tail, reason) in [
        (vec![("00a4020c020102", "6982")], R::Denied(0x6982)),
        (
            vec![("00a4020c020102", "9000"), ("00b0000008", "628000009000")],
            R::Structure,
        ),
    ] {
        let mut pairs = vec![
            ("00a4040c07a0000002471001", "9000"),
            ("00a4020c020101", "9000"),
            ("00b0000008", "610201029000"),
        ];
        pairs.extend(tail);
        let script = Script::pairs(&pairs)?;
        let record = script.record.clone();
        let mut control = Control::default();
        let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
        c.select_emrtd(&mut control)?;
        c.open_file(
            CardFile::data_group(DataGroupId::Dg1)?,
            8,
            FileAddressing::FileIdentifier,
            &mut control,
        )?;
        let mut bytes = [0; 4];
        assert_eq!(c.read_file(0, &mut bytes, &mut control)?, 4);
        assert_eq!(bytes, [0x61, 2, 1, 2]);
        assert_eq!(
            c.open_file(
                CardFile::data_group(DataGroupId::Dg2)?,
                8,
                FileAddressing::FileIdentifier,
                &mut control
            )
            .err()
            .map(|e| e.reason),
            Some(reason)
        );
        bytes.fill(0xa5);
        let calls = record.borrow().commands.len();
        assert_eq!(
            c.read_file(0, &mut bytes, &mut control)
                .err()
                .map(|e| e.reason),
            Some(R::Closed)
        );
        assert_eq!(bytes, [0xa5; 4]);
        assert_eq!(c.file_length(), Err(R::Closed));
        assert_eq!(record.borrow().commands.len(), calls);
        assert_eq!(record.borrow().closes, 1);
        assert!(!record.borrow().wrong);
    }
    Ok(())
}
#[test]
fn short_file_reads_fill_only_received_ranges_and_do_not_infer_eof() -> TestResult {
    let script = Script::pairs(&[
        ("00a4040c07a0000002471001", "9000"),
        ("00a4020c020101", "9000"),
        ("00b0000008", "610600019000"),
        ("00b0000404", "02039000"),
        ("00b0000602", "04059000"),
    ])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    assert_eq!(
        c.open_file(
            CardFile::data_group(DataGroupId::Dg1)?,
            8,
            FileAddressing::FileIdentifier,
            &mut control
        )?,
        8
    );
    let mut out = [0xa5; 8];
    assert_eq!(c.read_file(0, &mut out, &mut control)?, 8);
    assert_eq!(out, [0x61, 6, 0, 1, 2, 3, 4, 5]);
    assert_eq!(record.borrow().commands.len(), 5);
    Ok(())
}
#[test]
fn invalid_lengths_denials_and_early_eof_clear_file_and_channel_state() -> TestResult {
    for (reply, reason) in [
        ("618201009000", R::Bounds),
        ("618000009000", R::Structure),
        ("610800016282", R::Truncated),
        ("6982", R::AccessDenied),
        ("6a82", R::FileNotFound),
        ("6282", R::Truncated),
    ] {
        let script = Script::pairs(&[("00a4040c07a0000002471001", "9000"), ("00b0810008", reply)])?;
        let record = script.record.clone();
        let mut control = Control::default();
        let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
        c.select_emrtd(&mut control)?;
        assert_eq!(
            c.open_file(
                CardFile::data_group(DataGroupId::Dg1)?,
                16,
                FileAddressing::ShortIdentifier,
                &mut control
            )
            .err()
            .map(|e| e.reason),
            Some(reason)
        );
        assert_eq!(record.borrow().closes, 1);
        assert_eq!(c.file_length(), Err(R::Closed));
    }
    Ok(())
}
#[test]
fn namespaces_and_explicit_master_reset_never_reuse_an_application_cache() -> TestResult {
    let script = Script::pairs(&[
        ("00a4040c07a0000002471001", "9000"),
        ("00a4000c", "9000"),
        ("00a4020c02011c", "9000"),
        ("00b0000008", "31009000"),
    ])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    c.reset_to_master(&mut control)?;
    let target = CardFile::new(
        CardScope::MasterFile,
        0x11c,
        None,
        FileExtent::Tlv {
            expected_tag: Some(0x31),
        },
    )?;
    assert_eq!(
        c.open_file(target, 8, FileAddressing::FileIdentifier, &mut control)?,
        2
    );
    let mut out = [0; 2];
    assert_eq!(c.read_file(0, &mut out, &mut control)?, 2);
    assert_eq!(out, [0x31, 0]);
    assert!(!record.borrow().wrong);
    let error = c
        .open_file(
            CardFile::data_group(DataGroupId::Dg1)?,
            8,
            FileAddressing::FileIdentifier,
            &mut control,
        )
        .err()
        .ok_or(TestError::Fixture)?;
    assert_eq!(error.reason, R::State);
    assert_eq!(record.borrow().commands.len(), 4);
    Ok(())
}

#[test]
fn missing_progress_and_wrong_tags_never_return_a_fabricated_cached_suffix() -> TestResult {
    for (prefix, reason) in [
        ("610600019000", R::NoProgress),
        ("620600019000", R::Structure),
    ] {
        let script = Script::pairs(&[
            ("00a4040c07a0000002471001", "9000"),
            ("00b0810008", prefix),
            ("00b0810404", "9000"),
        ])?;
        let record = script.record.clone();
        let mut control = Control::default();
        let mut c = CardConnection::open(script, CardCapabilities::short(), &mut control)?;
        c.select_emrtd(&mut control)?;
        let mut out = [0xa5; 8];
        let result = c
            .open_file(
                CardFile::data_group(DataGroupId::Dg1)?,
                8,
                FileAddressing::ShortIdentifier,
                &mut control,
            )
            .and_then(|_| c.read_file(0, &mut out, &mut control));
        assert_eq!(result.err().map(|e| e.reason), Some(reason));
        assert_eq!(out, [0xa5; 8]);
        assert_eq!(record.borrow().closes, 1);
    }
    Ok(())
}

#[test]
fn physical_recovery_and_fragment_fetch_share_one_operation_budget() -> TestResult {
    let script = Script::pairs(&[
        ("00a4040c07a0000002471001", "9000"),
        ("00b0810008", "61069000"),
        ("00b0810206", "016101"),
        ("00c0000001", "029000"),
    ])?;
    let record = script.record.clone();
    let mut control = Control::default();
    let caps = CardCapabilities::new(261, 258, false, false, 220, 2)?;
    let mut c = CardConnection::open(script, caps, &mut control)?;
    c.select_emrtd(&mut control)?;
    c.open_file(
        CardFile::data_group(DataGroupId::Dg1)?,
        8,
        FileAddressing::ShortIdentifier,
        &mut control,
    )?;
    let mut out = [0xa5; 8];
    assert_eq!(
        c.read_file(0, &mut out, &mut control)
            .err()
            .map(|v| v.reason),
        Some(R::Budget)
    );
    assert_eq!(out, [0xa5; 8]);
    assert_eq!(record.borrow().commands.len(), 4);
    assert_eq!(record.borrow().closes, 1);
    Ok(())
}

#[test]
fn large_files_make_bounded_partial_progress_without_exhausting_normal_reads() -> TestResult {
    use rmrtd_core::card_io::{CardControl, CardTransport, CardTransportErrorReason as T};
    use rmrtd_core::{CommandApduView, ExpectedLength};
    struct Card;
    impl zeroize::ZeroizeOnDrop for Card {}
    impl CardTransport for Card {
        fn open(&mut self, _control: &mut dyn CardControl) -> Result<(), T> {
            Ok(())
        }
        fn close(&mut self) -> Result<(), T> {
            Ok(())
        }
        fn transmit(
            &mut self,
            raw: &[u8],
            out: &mut [u8],
            _control: &mut dyn CardControl,
        ) -> Result<usize, T> {
            let command = CommandApduView::parse(raw).map_err(|_| T::Delivery)?;
            let header = command.header();
            let count = if header[1] == 0xb0 {
                usize::try_from(command.expected_length().map_or(0, ExpectedLength::value))
                    .map_err(|_| T::Delivery)?
            } else {
                0
            };
            let offset = if header[2] & 0x80 != 0 {
                usize::from(header[3])
            } else {
                usize::from(u16::from_be_bytes([header[2], header[3]]))
            };
            for (index, byte) in out
                .get_mut(..count)
                .ok_or(T::Delivery)?
                .iter_mut()
                .enumerate()
            {
                let value = offset.checked_add(index).ok_or(T::Delivery)?.to_be_bytes();
                *byte = *value.last().ok_or(T::Delivery)?;
            }
            let end = count.checked_add(2).ok_or(T::Delivery)?;
            out.get_mut(count..end)
                .ok_or(T::Delivery)?
                .copy_from_slice(&[0x90, 0]);
            Ok(end)
        }
    }
    let mut control = Control::default();
    let mut c = CardConnection::open(Card, CardCapabilities::short(), &mut control)?;
    c.select_emrtd(&mut control)?;
    let target = CardFile::new(
        CardScope::Emrtd,
        0x101,
        Some(1),
        FileExtent::Fixed { length: 5000 },
    )?;
    assert_eq!(
        c.open_file(target, 5000, FileAddressing::ShortIdentifier, &mut control)?,
        5000
    );
    let mut bytes = vec![0xa5; 5000];
    let first = c.read_file(0, &mut bytes, &mut control)?;
    assert_eq!(first, rmrtd_core::card_io::MAX_CARD_READ_BYTES);
    assert!(
        bytes
            .get(first..)
            .ok_or(TestError::Fixture)?
            .iter()
            .all(|b| *b == 0xa5)
    );
    let second = c.read_file(
        first,
        bytes.get_mut(first..).ok_or(TestError::Fixture)?,
        &mut control,
    )?;
    assert_eq!(first.checked_add(second), Some(5000));
    for (index, byte) in bytes.iter().enumerate() {
        assert_eq!(Some(byte), index.to_be_bytes().last());
    }
    Ok(())
}
