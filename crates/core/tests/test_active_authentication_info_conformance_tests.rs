// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{ActiveAuthenticationInfo, SecurityInfo};

#[test]
fn aa_check_required_identifier_matches_swift() {
    assert!(ActiveAuthenticationInfo::check_required_identifier(
        SecurityInfo::ID_AA_OID
    ));
    assert!(!ActiveAuthenticationInfo::check_required_identifier(
        "1.2.3.4"
    ));
}

#[test]
fn aa_object_identifier_and_protocol_string_match_swift()
-> Result<(), rmrtd_core::SecurityInfoError> {
    let aa = ActiveAuthenticationInfo::new(
        SecurityInfo::ID_AA_OID.to_string(),
        1,
        Some(SecurityInfo::ECDSA_PLAIN_SHA256_OID.to_string()),
    )?;
    assert_eq!(aa.object_identifier(), SecurityInfo::ID_AA_OID);
    assert_eq!(aa.protocol_oid_string(), "id-AA");
    assert_eq!(aa.version(), 1);
    Ok(())
}

#[test]
fn aa_signature_algorithm_oid_string_maps_all_swift_branches()
-> Result<(), rmrtd_core::SecurityInfoError> {
    let vectors = [
        (SecurityInfo::ECDSA_PLAIN_SHA1_OID, "ecdsa-plain-SHA1"),
        (SecurityInfo::ECDSA_PLAIN_SHA224_OID, "ecdsa-plain-SHA224"),
        (SecurityInfo::ECDSA_PLAIN_SHA256_OID, "ecdsa-plain-SHA256"),
        (SecurityInfo::ECDSA_PLAIN_SHA384_OID, "ecdsa-plain-SHA384"),
        (SecurityInfo::ECDSA_PLAIN_SHA512_OID, "ecdsa-plain-SHA512"),
        (
            SecurityInfo::ECDSA_PLAIN_RIPEMD160_OID,
            "ecdsa-plain-RIPEMD160",
        ),
    ];

    for (oid, expected) in vectors {
        let aa = ActiveAuthenticationInfo::new(
            SecurityInfo::ID_AA_OID.to_string(),
            1,
            Some(oid.to_string()),
        )?;
        assert_eq!(aa.signature_algorithm_oid(), Some(oid));
        assert_eq!(
            aa.signature_algorithm_oid_string().as_deref(),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn aa_constructor_rejects_unknown_or_missing_signature_oid() {
    let unknown = ActiveAuthenticationInfo::new(
        SecurityInfo::ID_AA_OID.to_string(),
        1,
        Some("1.2.3.4.5".to_string()),
    );
    assert!(unknown.is_err());

    let missing = ActiveAuthenticationInfo::new(SecurityInfo::ID_AA_OID.to_string(), 1, None);
    assert!(missing.is_err());
}

#[test]
fn aa_signature_algorithm_name_from_oid_matches_mapping() {
    assert_eq!(
        ActiveAuthenticationInfo::signature_algorithm_name_from_oid(
            SecurityInfo::ECDSA_PLAIN_SHA1_OID
        )
        .ok(),
        Some("SHA1withECDSA")
    );
    assert_eq!(
        ActiveAuthenticationInfo::signature_algorithm_name_from_oid(
            SecurityInfo::ECDSA_PLAIN_SHA224_OID
        )
        .ok(),
        Some("SHA224withECDSA")
    );
    assert_eq!(
        ActiveAuthenticationInfo::signature_algorithm_name_from_oid(
            SecurityInfo::ECDSA_PLAIN_SHA256_OID
        )
        .ok(),
        Some("SHA256withECDSA")
    );
    assert_eq!(
        ActiveAuthenticationInfo::signature_algorithm_name_from_oid(
            SecurityInfo::ECDSA_PLAIN_SHA384_OID
        )
        .ok(),
        Some("SHA384withECDSA")
    );
    assert_eq!(
        ActiveAuthenticationInfo::signature_algorithm_name_from_oid(
            SecurityInfo::ECDSA_PLAIN_SHA512_OID
        )
        .ok(),
        Some("SHA512withECDSA")
    );
    assert_eq!(
        ActiveAuthenticationInfo::signature_algorithm_name_from_oid(
            SecurityInfo::ECDSA_PLAIN_RIPEMD160_OID
        )
        .ok(),
        Some("RIPEMD160withECDSA")
    );
    assert!(ActiveAuthenticationInfo::signature_algorithm_name_from_oid("1.2.3.4").is_err());
}
