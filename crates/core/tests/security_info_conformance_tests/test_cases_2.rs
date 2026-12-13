// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use rmrtd_core::{SecurityInfo, SecurityInfoError};

use super::{integer_tlv, oid_tlv, tlv};
#[test]
fn security_info_parse_rejects_trailing_fields_for_terminal_authentication_optional_ef_cvca()
-> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_TA_OID);
        let version = integer_tlv(1);
        let ef_cvca = {
            let fid = tlv(&[0x04], &[0x01, 0x1C]);
            let sfi = tlv(&[0x04], &[0x1C]);
            let mut inner = Vec::new();
            inner.extend_from_slice(&fid);
            inner.extend_from_slice(&sfi);
            tlv(&[0x30], &inner)
        };
        let extra = integer_tlv(55);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&ef_cvca);
        val.extend_from_slice(&extra);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}

#[test]
fn security_info_parse_parses_terminal_authentication_info() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_TA_OID);
        let version = integer_tlv(1);
        // EF.CVCA reference sequence: file id 0x011C and short file id 0x1C.
        let ef_cvca = {
            let fid = tlv(&[0x04], &[0x01, 0x1C]);
            let sfi = tlv(&[0x04], &[0x1C]);
            let mut inner = Vec::new();
            inner.extend_from_slice(&fid);
            inner.extend_from_slice(&sfi);
            tlv(&[0x30], &inner)
        };

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&ef_cvca);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::TerminalAuthenticationInfo(v)) => {
            assert_eq!(v.object_identifier(), SecurityInfo::ID_TA_OID);
            assert_eq!(v.protocol_oid_string(), "id-TA");
            assert_eq!(v.version(), 1);
            assert_eq!(v.file_id(), Some(0x011C));
            assert_eq!(v.short_file_id(), Some(0x1C));
        }
        _ => {
            return Err(SecurityInfoError::InvalidStructure(
                rmrtd_core::errors::ErrorReason::InvalidInput,
            ));
        }
    }
    Ok(())
}

#[test]
fn terminal_authentication_protocol_oid_string_maps_all_branches() {
    let vectors = [
        (SecurityInfo::ID_TA_OID, "id-TA"),
        (SecurityInfo::ID_TA_RSA_OID, "id-TA-RSA"),
        (
            SecurityInfo::ID_TA_RSA_V1_5_SHA_1_OID,
            "id-TA-RSA-v1-5-SHA-1",
        ),
        (
            SecurityInfo::ID_TA_RSA_V1_5_SHA_256_OID,
            "id-TA-RSA-v1-5-SHA-256",
        ),
        (SecurityInfo::ID_TA_RSA_PSS_SHA_1_OID, "id-TA-RSA-PSS-SHA-1"),
        (
            SecurityInfo::ID_TA_RSA_PSS_SHA_256_OID,
            "id-TA-RSA-PSS-SHA-256",
        ),
        (SecurityInfo::ID_TA_ECDSA_OID, "id-TA-ECDSA"),
        (SecurityInfo::ID_TA_ECDSA_SHA_1_OID, "id-TA-ECDSA-SHA-1"),
        (SecurityInfo::ID_TA_ECDSA_SHA_224_OID, "id-TA-ECDSA-SHA-224"),
        (SecurityInfo::ID_TA_ECDSA_SHA_256_OID, "id-TA-ECDSA-SHA-256"),
    ];

    for (oid, expected) in vectors {
        assert_eq!(
            rmrtd_core::TerminalAuthenticationInfo::to_protocol_oid_string(oid),
            expected
        );
    }
}

#[test]
fn security_info_terminal_authentication_ef_cvca_with_extra_elements_is_rejected()
-> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_TA_OID);
        let version = integer_tlv(1);
        let ef_cvca = {
            let fid = tlv(&[0x04], &[0x01, 0x1C]);
            let sfi = tlv(&[0x04], &[0x1C]);
            let extra = tlv(&[0x04], &[0xAA]);
            let mut inner = Vec::new();
            inner.extend_from_slice(&fid);
            inner.extend_from_slice(&sfi);
            inner.extend_from_slice(&extra);
            tlv(&[0x30], &inner)
        };

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&ef_cvca);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}

#[test]
fn security_info_parse_parses_pace_domain_parameter_info() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_PACE_ECDH_GM);
        let version = super::standard_domain_algorithm(13)?;
        let parameter_id = integer_tlv(32);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&parameter_id);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::PaceDomainParameterInfo(v)) => {
            assert_eq!(v.object_identifier(), SecurityInfo::ID_PACE_ECDH_GM);
            assert_eq!(v.protocol_oid_string(), "id-PACE-ECDH-GM");
            assert_eq!(
                v.parameter_id().and_then(num_traits::ToPrimitive::to_i32),
                Some(32)
            );
            assert_eq!(
                v.domain_parameter_algorithm_oid()
                    .map_err(|_| SecurityInfoError::InvalidData(
                        rmrtd_core::errors::ErrorReason::ParseFailed
                    ))?,
                "1.2.840.10045.2.1"
            );
            assert!(
                v.is_ec_domain_parameter()
                    .map_err(|_| SecurityInfoError::InvalidData(
                        rmrtd_core::errors::ErrorReason::ParseFailed
                    ))?
            );
            assert!(
                !v.expose_secret_domain_parameter_der()
                    .expose_secret()
                    .is_empty()
            );
        }
        _ => {
            return Err(SecurityInfoError::InvalidStructure(
                rmrtd_core::errors::ErrorReason::InvalidInput,
            ));
        }
    }
    Ok(())
}

#[test]
fn security_info_parse_parses_chip_authentication_public_key_info() -> Result<(), SecurityInfoError>
{
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let ec_key = EcKey::generate(&group).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let pub_key = PKey::from_ec_key(ec_key).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let spki = pub_key.public_key_to_der().map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;

    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_PK_ECDH_OID);
        let key_id = integer_tlv(9);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&spki);
        val.extend_from_slice(&key_id);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::ChipAuthenticationPublicKeyInfo(v)) => {
            assert_eq!(v.object_identifier(), SecurityInfo::ID_PK_ECDH_OID);
            assert_eq!(v.key_id(), Some(9));
            assert_eq!(v.protocol_oid_string(), "id-PK-ECDH");
        }
        _ => {
            return Err(SecurityInfoError::InvalidStructure(
                rmrtd_core::errors::ErrorReason::InvalidInput,
            ));
        }
    }
    Ok(())
}

#[test]
fn security_info_parse_rejects_trailing_fields_for_chip_auth_public_key_optional_key_id()
-> Result<(), SecurityInfoError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let ec_key = EcKey::generate(&group).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let pub_key = PKey::from_ec_key(ec_key).map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;
    let spki = pub_key.public_key_to_der().map_err(|_| {
        SecurityInfoError::OpenSsl(rmrtd_core::errors::ErrorReason::CryptoOperationFailed)
    })?;

    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_PK_ECDH_OID);
        let key_id = integer_tlv(9);
        let extra = integer_tlv(77);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&spki);
        val.extend_from_slice(&key_id);
        val.extend_from_slice(&extra);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}

#[test]
fn security_info_parse_returns_none_for_unknown_oid() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv("1.2.3.4.5");
        let required = integer_tlv(1);
        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&required);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    assert!(instance.is_none());
    Ok(())
}

#[test]
fn security_info_parse_parses_efdir_info() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_EFDIR_OID);
        let efdir = tlv(&[0x04], &[0x61, 0x03, 0x4F, 0x01, 0x41]);
        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&efdir);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::EfdirInfo(v)) => {
            assert_eq!(v.object_identifier(), SecurityInfo::ID_EFDIR_OID);
            assert_eq!(v.protocol_oid_string(), "id-EFDIR");
            assert_eq!(v.efdir(), &[0x61, 0x03, 0x4F, 0x01, 0x41]);
        }
        _ => {
            return Err(SecurityInfoError::InvalidStructure(
                rmrtd_core::errors::ErrorReason::InvalidInput,
            ));
        }
    }
    Ok(())
}
