// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{ActiveAuthenticationInfo, PaceInfo, SecurityInfo, SecurityInfoError};

use super::{integer_tlv, oid_tlv, tlv};
#[test]
fn security_info_constants_and_aa_mapping_match_swift() -> Result<(), rmrtd_core::SecurityInfoError>
{
    assert_eq!(SecurityInfo::ID_AA_OID, "2.23.136.1.1.5");
    assert_eq!(SecurityInfo::ID_BSI, "0.4.0.127.0.7");
    assert_eq!(SecurityInfo::ID_PACE, "0.4.0.127.0.7.2.2.4");
    assert_eq!(
        SecurityInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_256,
        "0.4.0.127.0.7.2.2.4.6.4"
    );
    assert_eq!(
        SecurityInfo::ECDSA_PLAIN_SHA256_OID,
        "0.4.0.127.0.7.1.1.4.1.3"
    );

    let aa = ActiveAuthenticationInfo::new(
        SecurityInfo::ID_AA_OID.to_string(),
        1,
        Some(SecurityInfo::ECDSA_PLAIN_SHA512_OID.to_string()),
    )?;
    assert_eq!(aa.protocol_oid_string(), "id-AA");
    assert_eq!(
        aa.signature_algorithm_oid_string().as_deref(),
        Some("ecdsa-plain-SHA512")
    );
    Ok(())
}

#[test]
fn security_info_parse_parses_chip_authentication_info() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID);
        let version = integer_tlv(1);
        let key_id = integer_tlv(5);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&key_id);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::ChipAuthenticationInfo(v)) => {
            assert_eq!(
                v.object_identifier(),
                SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID
            );
            assert_eq!(v.version(), 1);
            assert_eq!(v.key_id(), Some(5));
            assert_eq!(v.protocol_oid_string(), "id-CA-ECDH-AES-CBC-CMAC-128");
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
fn security_info_parse_parses_pace_info() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_192);
        let version = integer_tlv(2);
        let parameter_id = integer_tlv(12);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&parameter_id);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::PaceInfo(v)) => {
            assert_eq!(
                v.object_identifier(),
                PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_192
            );
            assert_eq!(v.version(), 2);
            assert_eq!(v.parameter_id_i32(), Some(12));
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
fn security_info_parse_parses_active_authentication_info() -> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_AA_OID);
        let version = integer_tlv(1);
        let sig_alg = oid_tlv(SecurityInfo::ECDSA_PLAIN_SHA256_OID);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&sig_alg);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq)?;
    match instance {
        Some(SecurityInfo::ActiveAuthenticationInfo(v)) => {
            assert_eq!(v.object_identifier(), SecurityInfo::ID_AA_OID);
            assert_eq!(v.version(), 1);
            assert_eq!(
                v.signature_algorithm_oid_string().as_deref(),
                Some("ecdsa-plain-SHA256")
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
fn security_info_parse_rejects_active_authentication_info_without_signature_oid() {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_AA_OID);
        let version = integer_tlv(1);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq);
    assert!(instance.is_err());
}

#[test]
fn security_info_parse_rejects_active_authentication_info_with_unsupported_signature_oid() {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_AA_OID);
        let version = integer_tlv(1);
        let sig_alg = oid_tlv("1.2.3.4.5");

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&sig_alg);
        tlv(&[0x30], &val)
    };

    let instance = SecurityInfo::parse(&seq);
    assert!(instance.is_err());
}

#[test]
fn security_info_parse_rejects_trailing_fields_as_optional_data_when_extra_elements_exist()
-> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_AA_OID);
        let version = integer_tlv(1);
        let sig_alg = oid_tlv(SecurityInfo::ECDSA_PLAIN_SHA256_OID);
        let extra = integer_tlv(99);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&sig_alg);
        val.extend_from_slice(&extra);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}

#[test]
fn security_info_parse_rejects_trailing_fields_for_chip_authentication_optional_key_id()
-> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_CA_ECDH_AES_CBC_CMAC_128_OID);
        let version = integer_tlv(1);
        let key_id = integer_tlv(7);
        let extra = integer_tlv(99);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&key_id);
        val.extend_from_slice(&extra);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}

#[test]
fn security_info_parse_rejects_trailing_fields_for_pace_optional_parameter_id()
-> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_192);
        let version = integer_tlv(2);
        let parameter_id = integer_tlv(12);
        let extra = integer_tlv(88);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&version);
        val.extend_from_slice(&parameter_id);
        val.extend_from_slice(&extra);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}

#[test]
fn security_info_parse_rejects_trailing_fields_for_pace_domain_parameter_optional_parameter_id()
-> Result<(), SecurityInfoError> {
    let seq = {
        let oid = oid_tlv(SecurityInfo::ID_PACE_ECDH_GM);
        let domain_parameter = {
            let alg_oid = oid_tlv("1.2.840.10045.2.1");
            let null = tlv(&[0x05], &[]);
            let mut inner = Vec::new();
            inner.extend_from_slice(&alg_oid);
            inner.extend_from_slice(&null);
            tlv(&[0x30], &inner)
        };
        let parameter_id = integer_tlv(13);
        let extra = integer_tlv(44);

        let mut val = Vec::new();
        val.extend_from_slice(&oid);
        val.extend_from_slice(&domain_parameter);
        val.extend_from_slice(&parameter_id);
        val.extend_from_slice(&extra);
        tlv(&[0x30], &val)
    };

    assert!(SecurityInfo::parse(&seq).is_err());
    Ok(())
}
