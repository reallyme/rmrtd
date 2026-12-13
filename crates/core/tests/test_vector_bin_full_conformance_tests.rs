// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::{
    PassportValidationError, compute_data_group_digest_for_oid,
    verify_sod_signed_attributes_and_extract_content,
};
use std::collections::{BTreeMap, BTreeSet};
use yasna::models::ObjectIdentifier;

fn synthetic_cms_sod() -> Result<rmrtd_core::memory::SensitiveBytes, PassportValidationError> {
    encode_lds_envelope(
        0x77,
        include_bytes!("../../../vectors/cms/sod_rsa_sha256.der"),
    )
    .map_err(|source| PassportValidationError::DataGroupValidation {
        group: rmrtd_core::DataGroupId::Sod,
        source,
    })
}

fn parse_lds_security_object_for_test(
    der: &[u8],
) -> Result<(String, BTreeMap<u8, Vec<u8>>), PassportValidationError> {
    let parsed = yasna::parse_der(der, |reader| {
        reader.read_sequence(|reader| {
            let version = reader.next().read_u64()?;
            if version > 1 {
                return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
            }

            let hash_oid = reader.next().read_sequence(|reader| {
                let oid = reader.next().read_oid()?;
                loop {
                    let maybe_extra = reader.read_optional(|reader| reader.read_der())?;
                    if maybe_extra.is_none() {
                        break;
                    }
                }
                Ok(oid)
            })?;

            let mut dg_hashes: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
            reader.next().read_sequence_of(|reader| {
                let (dg_number, dg_hash) = reader.read_sequence(|reader| {
                    let dg_number_u64 = reader.next().read_u64()?;
                    let dg_hash = reader.next().read_bytes()?;
                    Ok((dg_number_u64, dg_hash))
                })?;
                if (1..=16).contains(&dg_number) {
                    let dg_number_u8 = u8::try_from(dg_number)
                        .map_err(|_| yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid))?;
                    if dg_hashes.contains_key(&dg_number_u8) {
                        return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
                    }
                    dg_hashes.insert(dg_number_u8, dg_hash);
                }
                Ok(())
            })?;

            let _ = reader.read_optional(|reader| reader.read_der())?;
            if dg_hashes.is_empty() {
                return Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid));
            }
            Ok((oid_to_string(&hash_oid), dg_hashes))
        })
    })
    .map_err(|_| {
        PassportValidationError::LdsSecurityObjectParse(
            rmrtd_core::errors::ErrorReason::ParseFailed,
        )
    })?;

    Ok(parsed)
}

fn oid_to_string(oid: &ObjectIdentifier) -> String {
    oid.components()
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn verify_suite_integrity(
    sod: &[u8],
    hashed_data_groups: &[(u8, &[u8])],
    expected_hash_dg_set: &[u8],
) -> Result<(), PassportValidationError> {
    let lds_security_object = verify_sod_signed_attributes_and_extract_content(sod)?;
    let (digest_oid, dg_hashes) = parse_lds_security_object_for_test(&lds_security_object)?;

    let expected_set = expected_hash_dg_set
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let actual_set = dg_hashes.keys().copied().collect::<BTreeSet<_>>();
    assert_eq!(actual_set, expected_set);

    for (dg_number, raw_data_group) in hashed_data_groups {
        let expected_hash = dg_hashes
            .get(dg_number)
            .ok_or(PassportValidationError::SodMissingDataGroupHash(*dg_number))?;
        let actual_hash = compute_data_group_digest_for_oid(digest_oid.as_str(), raw_data_group)?;
        assert_eq!(&actual_hash, expected_hash);
    }

    Ok(())
}

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_suite_has_full_hash_conformance_for_all_supplied_bins()
-> Result<(), PassportValidationError> {
    let sod = bsi_fixture::read("EF_SOD.bin")?;
    let sod = sod.as_slice();
    let dg1 = bsi_fixture::read("Datagroup1.bin")?;
    let dg1 = dg1.as_slice();
    let dg2 = bsi_fixture::read("Datagroup2.bin")?;
    let dg2 = dg2.as_slice();
    let dg3 = bsi_fixture::read("Datagroup3.bin")?;
    let dg3 = dg3.as_slice();
    let dg14 = bsi_fixture::read("Datagroup14.bin")?;
    let dg14 = dg14.as_slice();

    verify_suite_integrity(
        sod,
        &[(1, dg1), (2, dg2), (3, dg3), (14, dg14)],
        &[1, 2, 3, 14],
    )
}

#[test]
fn synthetic_cms_suite_has_full_hash_conformance_for_all_supplied_groups()
-> Result<(), PassportValidationError> {
    let sod = synthetic_cms_sod()?;

    verify_suite_integrity(
        &sod,
        &[(1, b"synthetic DG1"), (2, b"synthetic DG2")],
        &[1, 2],
    )
}

#[test]
fn synthetic_aa_suite_has_full_hash_conformance_including_dg15()
-> Result<(), PassportValidationError> {
    let sod = include_bytes!("../../../vectors/active_authentication/sod_rsa.der");
    let dg15 = include_bytes!("../../../vectors/active_authentication/rsa_2048_dg15.der");
    verify_suite_integrity(sod, &[(1, &[0x61, 0x00]), (15, dg15)], &[1, 15])
}

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_sod_explicitly_omits_dg4_and_dg15_hash_entries() -> Result<(), PassportValidationError> {
    let sod = bsi_fixture::read("EF_SOD.bin")?;
    let sod = sod.as_slice();
    let lds_security_object = verify_sod_signed_attributes_and_extract_content(sod)?;
    let (_, dg_hashes) = parse_lds_security_object_for_test(&lds_security_object)?;
    assert!(!dg_hashes.contains_key(&4));
    assert!(!dg_hashes.contains_key(&15));
    Ok(())
}

#[test]
fn conformance_hash_sets_detect_modified_identity_and_public_key_bytes()
-> Result<(), PassportValidationError> {
    let synthetic_sod = synthetic_cms_sod()?;
    let cases: &[(u8, &[u8], &[u8])] = &[
        (1, &synthetic_sod, b"synthetic DG1"),
        (
            15,
            include_bytes!("../../../vectors/active_authentication/sod_rsa.der"),
            include_bytes!("../../../vectors/active_authentication/rsa_2048_dg15.der"),
        ),
    ];
    for (number, sod, data_group) in cases {
        let lds = verify_sod_signed_attributes_and_extract_content(sod)?;
        let (oid, hashes) = parse_lds_security_object_for_test(&lds)?;
        let expected = hashes
            .get(number)
            .ok_or(PassportValidationError::SodMissingDataGroupHash(*number))?;
        let original = compute_data_group_digest_for_oid(&oid, data_group)?;
        assert_eq!(&original, expected);
        let mut tampered = zeroize::Zeroizing::new(data_group.to_vec());
        tampered[0] ^= 0x01;
        let actual = compute_data_group_digest_for_oid(&oid, &tampered)?;
        assert_ne!(&actual, expected);
    }
    Ok(())
}
