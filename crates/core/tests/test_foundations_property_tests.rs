// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest::prelude::any;
use proptest::{collection, prop_assert, prop_assert_eq, proptest};
use rmrtd_core::DataGroupBuffer;

proptest! {
    #[test]
    fn hostile_envelopes_and_cursor_reads_are_bounded_and_transactional(
        input in collection::vec(any::<u8>(), 0..2048),
    ) {
        if let Ok(mut cursor) = DataGroupBuffer::new(&input) {
            prop_assert_eq!(cursor.raw(), input.as_slice());
            while cursor.position() < cursor.raw().len() {
                let start = cursor.position();
                if cursor.get_next_tag().is_err() {
                    prop_assert_eq!(cursor.position(), start);
                    break;
                }
                prop_assert!(cursor.position() > start);
                let before_value = cursor.position();
                if cursor.get_next_value().is_err() {
                    prop_assert_eq!(cursor.position(), before_value);
                    break;
                }
                prop_assert!(cursor.position() > before_value);
                prop_assert!(cursor.position() <= input.len());
            }
        }
    }
}
