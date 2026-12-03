// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::{ErrorReason, SecurityInfoErrorReason as Reason};
use rmrtd_core::security::infos::{Agreement, SymmetricSuite};
use rmrtd_core::{ChipAuthenticationInfo, SecurityInfoError};

#[test]
fn ca_metadata_resolves_all_eight_registered_suites() -> Result<(), SecurityInfoError> {
    // ICAO Doc 9303-11 9.2.7 assigns the two agreement branches and four
    // suite leaves; 9.7.1.1–9.7.1.2 independently specify their KDF hashes.
    let agreements = [(1, Agreement::Dh, "DH"), (2, Agreement::Ecdh, "ECDH")];
    let suites = [
        (1, SymmetricSuite::Tdes, "DESede", 128, "SHA-1"),
        (2, SymmetricSuite::Aes128, "AES", 128, "SHA-1"),
        (3, SymmetricSuite::Aes192, "AES", 192, "SHA-256"),
        (4, SymmetricSuite::Aes256, "AES", 256, "SHA-256"),
    ];
    for (branch, agreement, agreement_name) in agreements {
        for (leaf, suite, cipher_name, width, hash_name) in suites {
            let oid = format!("0.4.0.127.0.7.2.2.3.{branch}.{leaf}");
            let absent = ChipAuthenticationInfo::new(oid.clone(), 1, None)?;
            assert_eq!(absent.agreement(), agreement);
            assert_eq!(absent.symmetric_suite(), suite);
            assert_eq!(absent.key_id(), None);
            let explicit_zero = ChipAuthenticationInfo::new(oid.clone(), 1, Some(0))?;
            assert_eq!(explicit_zero.key_id(), Some(0));
            assert_eq!(
                ChipAuthenticationInfo::to_key_agreement_algorithm(&oid)?,
                agreement_name
            );
            assert_eq!(
                ChipAuthenticationInfo::to_cipher_algorithm(&oid)?,
                cipher_name
            );
            assert_eq!(ChipAuthenticationInfo::to_key_length(&oid)?, width);
            assert_eq!(
                ChipAuthenticationInfo::to_digest_algorithm(&oid)?,
                hash_name
            );
        }
    }
    Ok(())
}

#[test]
fn ca_host_metadata_rejects_invalid_identifiers_versions_and_references() {
    const OVERSIZED_OID_BYTES: usize = 65_536;
    let oversized = "0".repeat(OVERSIZED_OID_BYTES);
    for oid in [
        "",
        "0.4.0.127.0.7.2.2.3.01.2",
        "0.4.0.127.0.7.2.2.3.1.0",
        "0.4.0.127.0.7.2.2.3.1.5",
        "0.4.0.127.0.7.2.2.3.3.2",
        "0.4.0.127.0.7.2.2.3.1.2 ",
        oversized.as_str(),
    ] {
        assert!(matches!(
            ChipAuthenticationInfo::new(oid.to_owned(), 1, None),
            Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput))
        ));
        assert!(matches!(
            ChipAuthenticationInfo::to_key_agreement_algorithm(oid),
            Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput))
        ));
    }
    let protocol = ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID;
    for version in [i32::MIN, -1, 0, 3, i32::MAX] {
        assert!(matches!(
            ChipAuthenticationInfo::new(protocol.to_owned(), version, None),
            Err(SecurityInfoError::Validation(Reason::Version))
        ));
    }
    assert!(matches!(
        ChipAuthenticationInfo::new(protocol.to_owned(), 1, Some(-1)),
        Err(SecurityInfoError::Validation(Reason::Identifier))
    ));
}
