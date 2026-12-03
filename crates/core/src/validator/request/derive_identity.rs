// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::DerivedPassportIdentity;
use crate::dg::{dg1, dg11};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

pub(super) fn derive_identity_from_dg1_and_dg11(
    dg1_result: &dg1::Dg1Validation,
    dg11_result: Option<&dg11::Dg11Validation>,
) -> DerivedPassportIdentity {
    let get = |key: &str| {
        dg1_result
            .expose_secret_elements()
            .get(key)
            .map(|value| value.expose_secret())
    };

    let document_code = get("5F03").unwrap_or_default();
    let document_type = document_code.chars().next().map(|ch| ch.to_string());
    let document_sub_type = document_code.chars().last().map(|ch| ch.to_string());

    let document_number = Some(dg1_result.mrz().identity().document_number().to_owned());
    let issuing_authority = get("5F28").map(ToOwned::to_owned);
    let document_expiry_date = get("59").map(ToOwned::to_owned);
    let date_of_birth = get("5F57").map(ToOwned::to_owned);
    let gender = get("5F35").map(ToOwned::to_owned);
    let nationality = get("5F2C").map(ToOwned::to_owned);
    let passport_mrz = get("5F1F").map(ToOwned::to_owned);

    let name_source = dg11_result
        .and_then(|value| {
            value
                .expose_secret_full_name()
                .map(ExposeSecret::expose_secret)
        })
        .or_else(|| get("5B"))
        .unwrap_or_default();
    let mut names = name_source.split("<<");
    let last_name = names.next().map(normalize_name);
    let first_components = Zeroizing::new(
        names
            .map(normalize_name)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>(),
    );
    let first_name = if first_components.is_empty() {
        None
    } else {
        Some(first_components.join(" "))
    };

    let place_of_birth = dg11_result.and_then(|v| {
        v.expose_secret_place_of_birth()
            .map(|s| s.expose_secret().to_owned())
    });
    let residence_address = dg11_result.and_then(|v| {
        v.expose_secret_address()
            .map(|s| s.expose_secret().to_owned())
    });
    let phone_number = dg11_result.and_then(|v| {
        v.expose_secret_telephone()
            .map(|s| s.expose_secret().to_owned())
    });
    let personal_number = dg11_result.and_then(|v| {
        v.expose_secret_personal_number()
            .map(|s| s.expose_secret().to_owned())
    });

    DerivedPassportIdentity {
        document_type,
        document_sub_type,
        document_number,
        issuing_authority,
        document_expiry_date,
        date_of_birth,
        gender,
        nationality,
        last_name,
        first_name,
        passport_mrz,
        place_of_birth,
        residence_address,
        phone_number,
        personal_number,
    }
}

fn normalize_name(value: &str) -> String {
    // The replacement is a temporary PII copy; the returned projection enters
    // DerivedPassportIdentity, whose owner erases it on drop.
    let normalized = Zeroizing::new(value.replace('<', " "));
    normalized.trim().to_owned()
}
