// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::verify_sod_data_group_hashes;
use crate::dg::com::{ComValidation, validate_com};
use crate::errors::{
    DataGroupValidationError, ErrorReason, LdsErrorReason, PassportValidationError,
};
use sha2::{Digest, Sha256};
use yasna::models::ObjectIdentifier;

const COM: &[u8] = &[
    0x60, 20, 0x5F, 1, 4, b'0', b'1', b'0', b'7', 0x5F, 0x36, 6, b'0', b'4', b'0', b'0', b'0',
    b'0', 0x5C, 2, 0x61, 0x75,
];

fn com() -> Result<ComValidation, DataGroupValidationError> {
    validate_com(COM)
}

fn security_object(groups: &[u64], version: u64, versions: Option<(&str, &str)>) -> Vec<u8> {
    yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_u64(version);
            writer.next().write_sequence(|writer| {
                writer.next().write_oid(&ObjectIdentifier::from_slice(&[
                    2, 16, 840, 1, 101, 3, 4, 2, 1,
                ]));
            });
            writer.next().write_sequence(|writer| {
                for number in groups {
                    writer.next().write_sequence(|writer| {
                        writer.next().write_u64(*number);
                        writer
                            .next()
                            .write_bytes(&Sha256::digest(b"synthetic group"));
                    });
                }
            });
            if let Some((lds, unicode)) = versions {
                writer.next().write_sequence(|writer| {
                    writer.next().write_printable_string(lds);
                    writer.next().write_printable_string(unicode);
                });
            }
        })
    })
}

fn is_metadata_error(
    result: Result<Vec<crate::dg::hash::DataGroupHash>, PassportValidationError>,
    reason: LdsErrorReason,
) {
    assert!(
        matches!(result, Err(PassportValidationError::DataGroupValidation {
        source: DataGroupValidationError::Lds(found), ..
    }) if found == reason)
    );
}

#[test]
fn hash_boundary_checks_inventory_before_success() -> Result<(), DataGroupValidationError> {
    let com = com()?;
    let der = security_object(&[1, 2], 0, None);
    let groups: &[(u8, &[u8])] = &[(1, b"synthetic group")];
    let verified = verify_sod_data_group_hashes(&com, &der, groups);
    assert!(matches!(verified, Ok(values) if values.len() == 1 && values[0].is_match));
    is_metadata_error(
        verify_sod_data_group_hashes(&com, &security_object(&[1, 2, 3], 0, None), groups),
        LdsErrorReason::InventoryMismatch,
    );
    is_metadata_error(
        verify_sod_data_group_hashes(&com, &der, &[(3, b"synthetic group")]),
        LdsErrorReason::UnlistedDataGroup,
    );
    is_metadata_error(
        verify_sod_data_group_hashes(
            &com,
            &der,
            &[(1, b"synthetic group"), (1, b"synthetic group")],
        ),
        LdsErrorReason::DuplicateDataGroup,
    );
    assert!(matches!(
        verify_sod_data_group_hashes(&com, &der, &[(1, b"changed")]),
        Err(PassportValidationError::SodDataGroupHashMismatch { dg_number: 1, .. })
    ));
    Ok(())
}

#[test]
fn malformed_signed_inventories_are_rejected() -> Result<(), DataGroupValidationError> {
    let com = com()?;
    for numbers in [
        &[][..],
        &[1][..],
        &[1, 1][..],
        &[0, 1, 2][..],
        &[1, 2, 17][..],
    ] {
        assert!(matches!(
            verify_sod_data_group_hashes(
                &com,
                &security_object(numbers, 0, None),
                &[(1, b"synthetic group")]
            ),
            Err(PassportValidationError::LdsSecurityObjectParse(
                ErrorReason::ParseFailed
            ))
        ));
    }
    Ok(())
}

#[test]
fn signed_versions_are_bound_to_com() -> Result<(), DataGroupValidationError> {
    let com = com()?;
    let groups: &[(u8, &[u8])] = &[(1, b"synthetic group")];
    assert!(
        verify_sod_data_group_hashes(
            &com,
            &security_object(&[1, 2], 1, Some(("0107", "040000"))),
            groups
        )
        .is_ok()
    );
    for versions in [("0108", "040000"), ("0107", "060000")] {
        is_metadata_error(
            verify_sod_data_group_hashes(
                &com,
                &security_object(&[1, 2], 1, Some(versions)),
                groups,
            ),
            LdsErrorReason::VersionMismatch,
        );
    }
    for (version, versions) in [(0, Some(("0107", "040000"))), (1, None), (2, None)] {
        assert!(matches!(
            verify_sod_data_group_hashes(
                &com,
                &security_object(&[1, 2], version, versions),
                groups
            ),
            Err(PassportValidationError::LdsSecurityObjectParse(_))
        ));
    }
    Ok(())
}
