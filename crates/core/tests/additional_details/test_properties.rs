// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::one;
use proptest::prelude::any;
use proptest::{collection, prop_assert, prop_assert_eq, proptest};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::dg::{dg11::validate_dg11, dg12::validate_dg12};
use secrecy::ExposeSecret;
proptest! {
    #[test]
    fn arbitrary_detail_input_is_bounded_and_exact(input in collection::vec(any::<u8>(),0..2048)) {
        if let Ok(parsed)=validate_dg11(&input) {prop_assert_eq!(parsed.details().raw(),input.as_slice());}
        if let Ok(parsed)=validate_dg12(&input) {prop_assert_eq!(parsed.details().raw(),input.as_slice());}
    }
    #[test]
    fn valid_free_form_fields_preserve_all_bytes(text in "[A-Za-z0-9 <>]{0,99}") {
        let wire=one(0x6c,0x5f19,text.as_bytes());prop_assert!(wire.is_ok());
        if let Ok(wire)=wire {
            let parsed=validate_dg12(&wire);prop_assert!(parsed.is_ok());
            if let Ok(parsed)=parsed {
                prop_assert_eq!(parsed.expose_secret_issuing_authority().map(ExposeSecret::expose_secret),Some(text.as_str()));
                let encoded=parsed.encode_lds();prop_assert!(encoded.is_ok());
                if let Ok(encoded)=encoded {prop_assert_eq!(encoded.as_slice(),wire.as_slice());}
            }
        }
    }
}
