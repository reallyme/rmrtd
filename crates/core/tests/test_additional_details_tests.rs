// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "additional_details/test_dates_text.rs"]
mod dates_text;
#[path = "additional_details/test_framing.rs"]
mod framing;
#[path = "additional_details/test_limits_ownership.rs"]
mod limits_ownership;
#[path = "additional_details/test_properties.rs"]
mod properties;
#[path = "additional_details/test_support.rs"]
mod support;
use rmrtd_core::dg::additional_details::{DetailFamily, DetailTag};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::dg::{dg11::validate_dg11, dg12::validate_dg12};
use rmrtd_core::errors::{DataGroupValidationError, DetailErrorReason};
use secrecy::ExposeSecret;
use support::{all_document, all_personal, declared, envelope};
#[test]
fn all_personal_details_have_typed_borrowed_views() -> Result<(), DataGroupValidationError> {
    let fields = all_personal()?;
    let wire = envelope(0x6b, &declared(0x6b, &fields), &fields)?;
    let parsed = validate_dg11(&wire)?;
    let details = parsed.details();
    assert_eq!(details.family(), DetailFamily::Personal);
    assert_eq!(details.tags().collect::<Vec<_>>(), DetailTag::PERSONAL);
    assert_eq!(
        parsed
            .expose_secret_full_name()
            .map(ExposeSecret::expose_secret),
        Some("SYNTHETIC<<ALPHA")
    );
    assert_eq!(parsed.expose_secret_other_names().map(<[_]>::len), Some(2));
    assert_eq!(
        parsed
            .expose_secret_personal_number()
            .map(ExposeSecret::expose_secret),
        Some("ID123")
    );
    assert_eq!(
        parsed
            .expose_secret_date_of_birth()
            .map(ExposeSecret::expose_secret),
        Some("19900201")
    );
    assert_eq!(
        parsed.expose_secret_place_of_birth_list().map(<[_]>::len),
        Some(2)
    );
    assert_eq!(parsed.expose_secret_address_list().map(<[_]>::len), Some(2));
    assert_eq!(
        parsed.expose_secret_td_numbers_list().map(<[_]>::len),
        Some(2)
    );
    for (actual, expected) in [
        (parsed.expose_secret_place_of_birth(), "CITY<REGION"),
        (parsed.expose_secret_address(), "ROAD<CITY"),
        (parsed.expose_secret_telephone(), "+123456"),
        (parsed.expose_secret_profession(), "ENGINEER"),
        (parsed.expose_secret_title(), "TITLE"),
        (parsed.expose_secret_personal_summary(), "SUMMARY"),
        (parsed.expose_secret_td_numbers(), "DOC1<DOC2"),
        (parsed.expose_secret_custody_info(), "CUSTODY"),
    ] {
        assert_eq!(actual.map(ExposeSecret::expose_secret), Some(expected));
    }
    assert_eq!(
        parsed.expose_secret_other_names().map(|names| names
            .iter()
            .map(ExposeSecret::expose_secret)
            .collect::<Vec<_>>()),
        Some(vec!["OTHER<<BETA", "OTHER<<GAMMA"])
    );
    assert_eq!(
        parsed
            .expose_secret_proof_of_citizenship()
            .map(|bytes| bytes.as_slice()),
        Some([0xff, 0xd8, 0xff, 0xd9].as_slice())
    );
    assert!(details.image(DetailTag::ProofOfCitizenship).is_some());
    assert_eq!(parsed.encode_lds()?.as_slice(), wire);
    assert_eq!(details.encode_normalized()?.as_slice(), wire);
    Ok(())
}
#[test]
fn all_document_details_have_typed_borrowed_views() -> Result<(), DataGroupValidationError> {
    let fields = all_document()?;
    let wire = envelope(0x6c, &declared(0x6c, &fields), &fields)?;
    let parsed = validate_dg12(&wire)?;
    let details = parsed.details();
    assert_eq!(details.family(), DetailFamily::Document);
    assert_eq!(details.tags().collect::<Vec<_>>(), DetailTag::DOCUMENT);
    assert_eq!(
        parsed
            .expose_secret_issuing_authority()
            .map(ExposeSecret::expose_secret),
        Some("AUTHORITY")
    );
    assert_eq!(
        parsed
            .expose_secret_names_of_other_persons()
            .map(<[_]>::len),
        Some(1)
    );
    assert_eq!(
        parsed
            .expose_secret_date_of_issue()
            .map(ExposeSecret::expose_secret),
        Some("20240201")
    );
    assert_eq!(
        parsed
            .expose_secret_personalization_time()
            .map(ExposeSecret::expose_secret),
        Some("20240201235959")
    );
    assert_eq!(
        parsed
            .expose_secret_personalization_device_serial_nr()
            .map(ExposeSecret::expose_secret),
        Some("SER123")
    );
    for (actual, expected) in [
        (parsed.expose_secret_other_persons_details(), "OTHER<<DELTA"),
        (
            parsed.expose_secret_endorsements_or_observations(),
            "OBSERVATION",
        ),
        (parsed.expose_secret_tax_or_exit_requirements(), "EXIT"),
    ] {
        assert_eq!(actual.map(ExposeSecret::expose_secret), Some(expected));
    }
    assert_eq!(
        parsed
            .expose_secret_front_image()
            .map(|bytes| bytes.as_slice()),
        Some([0xff, 0xd8, 0xff, 0xd9].as_slice())
    );
    assert_eq!(
        details
            .image(DetailTag::RearImage)
            .map(|image| image.bytes().as_slice()),
        Some([0, 255, 128].as_slice())
    );
    assert_eq!(parsed.encode_lds()?.as_slice(), wire);
    assert_eq!(details.encode_normalized()?.as_slice(), wire);
    Ok(())
}
#[test]
fn dg11_personal_details_can_appear_independently() -> Result<(), DataGroupValidationError> {
    let fields = all_personal()?;
    // Appendix A.5 includes Profession without the other three fields.
    for field in fields
        .into_iter()
        .filter(|(tag, _)| matches!(tag, 0x5f13..=0x5f16))
    {
        let subset = [field];
        let wire = envelope(0x6b, &declared(0x6b, &subset), &subset)?;
        assert_eq!(validate_dg11(&wire)?.encode_lds()?.as_slice(), wire);
    }
    Ok(())
}

#[test]
fn normalized_encoders_match_independent_fixed_wire_fixtures()
-> Result<(), DataGroupValidationError> {
    for (raw, expected, personal) in [
        (
            include_str!("../../../vectors/positive/dg11_full_date_bcd.hex"),
            include_str!("../../../vectors/positive/dg11_full_date_bcd_normalized.hex"),
            true,
        ),
        (
            include_str!("../../../vectors/positive/dg12_personalization_bcd.hex"),
            include_str!("../../../vectors/positive/dg12_personalization_bcd_normalized.hex"),
            false,
        ),
    ] {
        let decode = |text: &str| {
            hex::decode(text.trim())
                .map_err(|_| DataGroupValidationError::Details(DetailErrorReason::InvalidText))
        };
        let raw = decode(raw)?;
        let expected = decode(expected)?;
        let details = if personal {
            validate_dg11(&raw)?.details().clone()
        } else {
            validate_dg12(&raw)?.details().clone()
        };
        assert_eq!(details.encode_lds()?.as_slice(), raw);
        assert_eq!(details.encode_normalized()?.as_slice(), expected);
        assert_ne!(raw, expected);
    }
    Ok(())
}
