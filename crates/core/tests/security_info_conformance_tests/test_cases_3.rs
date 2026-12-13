// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use rmrtd_core::{
    ActiveAuthenticationInfo, ChipAuthenticationInfo, ChipAuthenticationPublicKeyInfo,
    SecurityInfo, SecurityInfoError,
};

use super::{integer_tlv, oid_tlv, tlv};
#[test]
fn security_info_subtype_identifier_checks_match_swift() {
    assert!(ChipAuthenticationPublicKeyInfo::check_required_identifier(
        SecurityInfo::ID_PK_DH_OID
    ));
    assert!(ChipAuthenticationInfo::check_required_identifier(
        SecurityInfo::ID_CA_DH_AES_CBC_CMAC_256_OID
    ));
    assert!(ActiveAuthenticationInfo::check_required_identifier(
        SecurityInfo::ID_AA_OID
    ));
    assert!(!ActiveAuthenticationInfo::check_required_identifier(
        "1.2.3.4"
    ));
}

#[test]
fn chip_authentication_info_resolves_the_assigned_algorithms() -> Result<(), SecurityInfoError> {
    assert_eq!(
        ChipAuthenticationInfo::to_key_agreement_algorithm(
            SecurityInfo::ID_CA_DH_AES_CBC_CMAC_256_OID
        )?,
        "DH"
    );
    assert_eq!(
        ChipAuthenticationInfo::to_key_agreement_algorithm(
            SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID
        )?,
        "ECDH"
    );

    assert_eq!(
        ChipAuthenticationInfo::to_cipher_algorithm(SecurityInfo::ID_CA_DH_3DES_CBC_CBC_OID)?,
        "DESede"
    );
    assert_eq!(
        ChipAuthenticationInfo::to_cipher_algorithm(SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_256_OID)?,
        "AES"
    );

    assert_eq!(
        ChipAuthenticationInfo::to_key_length(SecurityInfo::ID_CA_ECDH_3DES_CBC_CBC_OID)?,
        128
    );
    assert_eq!(
        ChipAuthenticationInfo::to_key_length(SecurityInfo::ID_CA_DH_AES_CBC_CMAC_192_OID)?,
        192
    );
    assert_eq!(
        ChipAuthenticationInfo::to_key_length(SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_256_OID)?,
        256
    );
    assert_eq!(
        ChipAuthenticationInfo::to_digest_algorithm(SecurityInfo::ID_CA_DH_AES_CBC_CMAC_128_OID)?,
        "SHA-1"
    );
    assert_eq!(
        ChipAuthenticationInfo::to_digest_algorithm(SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_256_OID)?,
        "SHA-256"
    );

    Ok(())
}

#[test]
fn chip_authentication_info_invalid_oid_errors_are_typed() {
    let key_agreement_error = ChipAuthenticationInfo::to_key_agreement_algorithm("1.2.3");
    assert!(matches!(
        key_agreement_error,
        Err(SecurityInfoError::InvalidData(_))
    ));

    let cipher_error = ChipAuthenticationInfo::to_cipher_algorithm("1.2.3");
    assert!(matches!(
        cipher_error,
        Err(SecurityInfoError::InvalidData(_))
    ));

    let key_length_error = ChipAuthenticationInfo::to_key_length("1.2.3");
    assert!(matches!(
        key_length_error,
        Err(SecurityInfoError::InvalidData(_))
    ));
    let digest_error = ChipAuthenticationInfo::to_digest_algorithm("1.2.3");
    assert!(matches!(
        digest_error,
        Err(SecurityInfoError::InvalidData(_))
    ));
}

#[test]
fn chip_authentication_info_check_required_identifier_is_exhaustive() {
    let supported = [
        ChipAuthenticationInfo::ID_CA_DH_3DES_CBC_CBC_OID,
        ChipAuthenticationInfo::ID_CA_ECDH_3DES_CBC_CBC_OID,
        ChipAuthenticationInfo::ID_CA_DH_AES_CBC_CMAC_128_OID,
        ChipAuthenticationInfo::ID_CA_DH_AES_CBC_CMAC_192_OID,
        ChipAuthenticationInfo::ID_CA_DH_AES_CBC_CMAC_256_OID,
        ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID,
        ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_192_OID,
        ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_256_OID,
    ];

    for oid in supported {
        assert!(ChipAuthenticationInfo::check_required_identifier(oid));
    }

    assert!(!ChipAuthenticationInfo::check_required_identifier(
        "1.2.3.4.5"
    ));
}

#[test]
fn chip_authentication_info_protocol_oid_string_maps_all_branches() -> Result<(), SecurityInfoError>
{
    let vectors = [
        (
            ChipAuthenticationInfo::ID_CA_DH_3DES_CBC_CBC_OID,
            "id-CA-DH-3DES-CBC-CBC",
        ),
        (
            ChipAuthenticationInfo::ID_CA_DH_AES_CBC_CMAC_128_OID,
            "id-CA-DH-AES-CBC-CMAC-128",
        ),
        (
            ChipAuthenticationInfo::ID_CA_DH_AES_CBC_CMAC_192_OID,
            "id-CA-DH-AES-CBC-CMAC-192",
        ),
        (
            ChipAuthenticationInfo::ID_CA_DH_AES_CBC_CMAC_256_OID,
            "id-CA-DH-AES-CBC-CMAC-256",
        ),
        (
            ChipAuthenticationInfo::ID_CA_ECDH_3DES_CBC_CBC_OID,
            "id-CA-ECDH-3DES-CBC-CBC",
        ),
        (
            ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID,
            "id-CA-ECDH-AES-CBC-CMAC-128",
        ),
        (
            ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_192_OID,
            "id-CA-ECDH-AES-CBC-CMAC-192",
        ),
        (
            ChipAuthenticationInfo::ID_CA_ECDH_AES_CBC_CMAC_256_OID,
            "id-CA-ECDH-AES-CBC-CMAC-256",
        ),
    ];

    for (oid, expected_name) in vectors {
        let info = ChipAuthenticationInfo::new(oid.to_string(), 1, None)?;
        assert_eq!(info.protocol_oid_string(), expected_name);
    }
    let unknown = ChipAuthenticationInfo::new("1.2.3".to_string(), 1, None);
    assert!(matches!(unknown, Err(SecurityInfoError::InvalidData(_))));
    Ok(())
}

#[test]
fn chip_authentication_public_key_info_preserves_the_optional_reference()
-> Result<(), SecurityInfoError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let ec_key = EcKey::generate(&group).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let signing_key = PKey::from_ec_key(ec_key).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let spki = signing_key.public_key_to_der().map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let pub_key = PKey::public_key_from_der(&spki).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;

    assert!(ChipAuthenticationPublicKeyInfo::check_required_identifier(
        ChipAuthenticationPublicKeyInfo::ID_PK_DH_OID
    ));
    assert!(ChipAuthenticationPublicKeyInfo::check_required_identifier(
        ChipAuthenticationPublicKeyInfo::ID_PK_ECDH_OID
    ));
    assert!(!ChipAuthenticationPublicKeyInfo::check_required_identifier(
        "1.2.3.4.5"
    ));

    let dh_group = openssl::dh::Dh::get_2048_256()
        .and_then(|p| p.generate_key())
        .map_err(|_| {
            SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
        })?;
    let dh_private = PKey::from_dh(dh_group).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let encoded = dh_private.public_key_to_der().map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let dh_public = PKey::public_key_from_der(&encoded).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let dh_info = ChipAuthenticationPublicKeyInfo::new(
        ChipAuthenticationPublicKeyInfo::ID_PK_DH_OID.to_owned(),
        dh_public,
        None,
    )?;
    assert_eq!(dh_info.protocol_oid_string(), "id-PK-DH");
    assert_eq!(dh_info.key_id(), None);
    let zero_reference = ChipAuthenticationPublicKeyInfo::new(
        ChipAuthenticationPublicKeyInfo::ID_PK_DH_OID.to_owned(),
        dh_info.public_key().clone(),
        Some(0),
    )?;
    assert_eq!(zero_reference.key_id(), Some(0));
    assert_eq!(
        ChipAuthenticationPublicKeyInfo::to_key_agreement_algorithm(
            ChipAuthenticationPublicKeyInfo::ID_PK_DH_OID
        )?,
        "DH"
    );

    let ecdh_info = ChipAuthenticationPublicKeyInfo::new(
        ChipAuthenticationPublicKeyInfo::ID_PK_ECDH_OID.to_string(),
        pub_key.clone(),
        Some(7_i32),
    )?;
    assert_eq!(ecdh_info.protocol_oid_string(), "id-PK-ECDH");
    assert_eq!(ecdh_info.key_id(), Some(7));
    assert_eq!(
        ChipAuthenticationPublicKeyInfo::to_key_agreement_algorithm(
            ChipAuthenticationPublicKeyInfo::ID_PK_ECDH_OID
        )?,
        "ECDH"
    );

    let unknown = ChipAuthenticationPublicKeyInfo::new("1.2.3".to_string(), pub_key, None);
    assert!(matches!(unknown, Err(SecurityInfoError::InvalidData(_))));

    let invalid_agreement = ChipAuthenticationPublicKeyInfo::to_key_agreement_algorithm("1.2.3");
    assert!(matches!(
        invalid_agreement,
        Err(SecurityInfoError::InvalidData(_))
    ));

    Ok(())
}

#[test]
fn security_info_rejects_mismatched_pace_protocol_and_domain_parameter_algorithm() {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_PACE_DH_GM);
        let domain_parameter = {
            let alg_oid = oid_tlv("1.2.840.10045.2.1");
            let null = tlv(&[0x05], &[]);
            let mut inner = Vec::new();
            inner.extend_from_slice(&alg_oid);
            inner.extend_from_slice(&null);
            tlv(&[0x30], &inner)
        };
        let parameter_id = integer_tlv(32);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&domain_parameter);
        val.extend_from_slice(&parameter_id);
        tlv(&[0x30], &val)
    };

    let result = SecurityInfo::parse(&seq);
    assert!(matches!(
        result,
        Err(SecurityInfoError::Validation(
            rmrtd_core::errors::SecurityInfoErrorReason::Agreement
        ))
    ));
}
