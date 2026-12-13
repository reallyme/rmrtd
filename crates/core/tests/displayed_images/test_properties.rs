// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest::prelude::any;
use proptest::{collection, prop_assert, prop_assert_eq, proptest};
use rmrtd_core::dg::dg5::{Dg5Validation, validate_dg5};
use rmrtd_core::dg::displayed_images::{DisplayedImage, DisplayedImageKind};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::models::image_inspection::{ImageInspectionPolicy, inspect_image};
proptest! {
    #[test]
    fn hostile_image_inputs_do_not_bypass_encoded_and_dimension_limits(input in collection::vec(any::<u8>(),0..4096)) {
        if let Ok(report)=inspect_image(&input,ImageInspectionPolicy::default()) {
            prop_assert!(report.width()>0&&report.width()<=8192);
            prop_assert!(report.height()>0&&report.height()<=8192);
            prop_assert!(matches!(report.components(),1|3));
        }
        let _=rmrtd_core::parse_data_group(&input);
    }
    #[test]
    fn bounded_opaque_images_preserve_exact_payloads(input in collection::vec(any::<u8>(),0..2048)) {
        let image=DisplayedImage::new(DisplayedImageKind::Portrait,&input);prop_assert!(image.is_ok());
        if let Ok(image)=image {
            let group=Dg5Validation::new(vec![image]);prop_assert!(group.is_ok());
            if let Ok(group)=group {
                let encoded=group.encode_lds();prop_assert!(encoded.is_ok());
                if let Ok(encoded)=encoded {
                    let parsed=validate_dg5(&encoded);prop_assert!(parsed.is_ok());
                    if let Ok(parsed)=parsed {prop_assert_eq!(parsed.images()[0].bytes(),input.as_slice());}
                }
            }
        }
    }
}
