// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{LAYOUTS, Wire};
use proptest::prelude::any;
use proptest::{collection, prop_assert, prop_assert_eq, proptest};
use rmrtd_core::dg::dg1::validate_dg1;
use rmrtd_core::dg::mrz_info::{parse_mrz, parse_mrz_text};
proptest! {
    #[test]
    fn arbitrary_input_cannot_bypass_fixed_wire_length(input in collection::vec(any::<u8>(),0..512)) {
        if let Ok(parsed)=parse_mrz(&input) {
            prop_assert!(matches!(input.len(),72|88|90));
            prop_assert_eq!(parsed.raw(),input.as_slice());
            prop_assert!(input.iter().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||*b==b'<'));
        }
        let _=validate_dg1(&input);
        if let Ok(text)=std::str::from_utf8(&input) {let _=parse_mrz_text(text);}
    }
    #[test]
    fn independent_valid_number_variants_preserve_raw_padding(number in "[A-Z0-9]{1,9}") {
        for layout in LAYOUTS {
            let mut wire=Wire::new(layout);
            wire.bytes[wire.number.clone()].fill(b'<');
            for (slot,b) in wire.bytes[wire.number.clone()].iter_mut().zip(number.as_bytes()) {*slot = *b;}
            wire.refresh();
            let result=parse_mrz(&wire.bytes);
            prop_assert!(result.is_ok());
            if let Ok(parsed)=result {
                prop_assert_eq!(parsed.identity().document_number(),number.as_str());
                let encoded = parsed.encode_mrz();
                prop_assert_eq!(encoded.as_slice(),wire.bytes.as_slice());
            }
        }
    }
}
