// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
use rmrtd_core::{
    PassportValidationError, compute_data_group_digest_for_oid,
    verify_sod_signed_attributes_and_extract_content,
};
use std::collections::BTreeMap;
use yasna::models::ObjectIdentifier;

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg1_integrity_matches_hash_from_sod() -> Result<(), PassportValidationError> {
    let raw_dg1 = bsi_fixture::read("Datagroup1.bin")?;
    let raw_dg1 = raw_dg1.as_slice();
    let raw_sod = bsi_fixture::read("EF_SOD.bin")?;
    let raw_sod = raw_sod.as_slice();

    let lds_security_object = verify_sod_signed_attributes_and_extract_content(raw_sod)?;
    let (digest_oid, dg_hashes) = parse_lds_security_object_for_test(&lds_security_object)?;

    let expected_hash = dg_hashes
        .get(&1_u8)
        .ok_or(PassportValidationError::SodMissingDataGroupHash(1))?;
    let actual_hash = compute_data_group_digest_for_oid(digest_oid.as_str(), raw_dg1)?;

    if actual_hash != *expected_hash {
        return Err(PassportValidationError::SodDataGroupHashMismatch { dg_number: 1 });
    }
    Ok(())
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
