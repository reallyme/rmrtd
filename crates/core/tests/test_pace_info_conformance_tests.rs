// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::{
    PaceCipherAlgorithm, PaceDigestAlgorithm, PaceInfo, PaceInfoError, PaceKeyAgreementAlgorithm,
    PaceMappingType,
};

#[path = "pace_info/test_registry.rs"]
mod registry;

// Every caller supplies a bounded static fixture and a single-octet identifier.
// A construction failure must fail the test rather than substitute a malformed value.
#[allow(clippy::expect_used)]
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let identifier = <&[u8; 1]>::try_from(tag).expect("static single-octet test identifier");
    rmrtd_core::dg::encoding::encode_lds_envelope(u32::from(identifier[0]), value)
        .expect("bounded static test encoding")
        .to_vec()
}
fn oid_tlv(oid: &str) -> Result<Vec<u8>, PaceInfoError> {
    rmrtd_core::encode_oid_der(oid)
        .map_err(|_| PaceInfoError::InvalidData(ErrorReason::InvalidInput))
}

fn integer_tlv(value: u8) -> Vec<u8> {
    tlv(&[0x02], &[value])
}

#[test]
fn pace_info_accepts_the_registered_protocol_identifiers() {
    assert_eq!(PaceInfo::allowed_identifiers().len(), 19);
    assert!(PaceInfo::check_required_identifier(
        PaceInfo::ID_PACE_DH_GM_AES_CBC_CMAC_128
    ));
    assert!(PaceInfo::check_required_identifier(
        PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_256
    ));
    assert!(PaceInfo::check_required_identifier(
        PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_192
    ));
    assert!(!PaceInfo::check_required_identifier("1.2.3.4"));
}

#[test]
fn pace_info_preserves_the_received_protocol_and_parameter() -> Result<(), PaceInfoError> {
    let info = PaceInfo::new(
        PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_256.to_string(),
        2,
        Some(PaceInfo::PARAM_ID_ECP_NIST_P256_R1),
    )?;

    assert_eq!(
        info.object_identifier(),
        PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_256
    );
    assert_eq!(info.version(), 2);
    assert_eq!(
        info.parameter_id_i32(),
        Some(PaceInfo::PARAM_ID_ECP_NIST_P256_R1)
    );
    assert_eq!(
        info.protocol_oid_string(),
        "id-PACE-ECDH-CAM-AES-CBC-CMAC-256"
    );
    Ok(())
}

#[test]
fn pace_info_resolves_protocol_algorithms() -> Result<(), PaceInfoError> {
    assert_eq!(
        PaceInfo::to_mapping_type(PaceInfo::ID_PACE_DH_GM_AES_CBC_CMAC_128)?,
        PaceMappingType::Gm
    );
    assert_eq!(
        PaceInfo::to_mapping_type(PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_128)?,
        PaceMappingType::Im
    );
    assert_eq!(
        PaceInfo::to_mapping_type(PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_128)?,
        PaceMappingType::Cam
    );

    assert_eq!(
        PaceInfo::to_key_agreement_algorithm(PaceInfo::ID_PACE_DH_IM_AES_CBC_CMAC_256)?,
        PaceKeyAgreementAlgorithm::Dh
    );
    assert_eq!(
        PaceInfo::to_key_agreement_algorithm(PaceInfo::ID_PACE_ECDH_GM_AES_CBC_CMAC_256)?,
        PaceKeyAgreementAlgorithm::Ecdh
    );

    assert_eq!(
        PaceInfo::to_cipher_algorithm(PaceInfo::ID_PACE_DH_GM_3DES_CBC_CBC)?,
        PaceCipherAlgorithm::DesEde
    );
    assert_eq!(
        PaceInfo::to_cipher_algorithm(PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_256)?,
        PaceCipherAlgorithm::Aes
    );

    assert_eq!(
        PaceInfo::to_digest_algorithm(PaceInfo::ID_PACE_DH_GM_3DES_CBC_CBC)?,
        PaceDigestAlgorithm::Sha1
    );
    assert_eq!(
        PaceInfo::to_digest_algorithm(PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_192)?,
        PaceDigestAlgorithm::Sha256
    );

    assert_eq!(
        PaceInfo::to_key_length(PaceInfo::ID_PACE_DH_IM_3DES_CBC_CBC)?,
        128
    );
    assert_eq!(
        PaceInfo::to_key_length(PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_192)?,
        192
    );
    assert_eq!(
        PaceInfo::to_key_length(PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_256)?,
        256
    );

    Ok(())
}

#[test]
fn pace_info_parameter_spec_maps_expected_domain_ids() -> Result<(), PaceInfoError> {
    assert_eq!(
        PaceInfo::get_parameter_spec(PaceInfo::PARAM_ID_GFP_1024_160)?,
        0
    );
    assert_eq!(
        PaceInfo::get_parameter_spec(PaceInfo::PARAM_ID_GFP_2048_224)?,
        1
    );
    assert_eq!(
        PaceInfo::get_parameter_spec(PaceInfo::PARAM_ID_GFP_2048_256)?,
        2
    );
    assert!(PaceInfo::get_parameter_spec(PaceInfo::PARAM_ID_ECP_NIST_P256_R1)? > 0);
    assert!(PaceInfo::get_parameter_spec(PaceInfo::PARAM_ID_ECP_BRAINPOOL_P256_R1)? > 0);
    Ok(())
}

#[test]
fn pace_info_create_mapping_key_supports_dh_and_ecdh() -> Result<(), PaceInfoError> {
    let dh_info = PaceInfo::new(
        PaceInfo::ID_PACE_DH_GM_AES_CBC_CMAC_128.to_string(),
        2,
        Some(PaceInfo::PARAM_ID_GFP_2048_224),
    )?;
    let dh_key = dh_info.create_mapping_key()?;
    assert!(matches!(
        dh_key.id(),
        openssl::pkey::Id::DH | openssl::pkey::Id::DHX
    ));

    let ecdh_info = PaceInfo::new(
        PaceInfo::ID_PACE_ECDH_GM_AES_CBC_CMAC_128.to_string(),
        2,
        Some(PaceInfo::PARAM_ID_ECP_NIST_P256_R1),
    )?;
    let ecdh_key = ecdh_info.create_mapping_key()?;
    assert_eq!(ecdh_key.id().as_raw(), openssl::pkey::Id::EC.as_raw());

    Ok(())
}

#[test]
fn pace_info_returns_typed_errors_for_invalid_values() {
    assert!(matches!(
        PaceInfo::to_mapping_type("1.2.3"),
        Err(PaceInfoError::InvalidData(_))
    ));
    assert!(matches!(
        PaceInfo::to_key_agreement_algorithm("1.2.3"),
        Err(PaceInfoError::UnsupportedAgreementAlgorithm(_))
    ));
    assert!(matches!(
        PaceInfo::to_key_length("1.2.3"),
        Err(PaceInfoError::InvalidData(_))
    ));
    assert!(matches!(
        PaceInfo::get_parameter_spec(-42),
        Err(PaceInfoError::InvalidData(_))
    ));
}

#[test]
fn pace_protocol_names_follow_the_registered_namespace() -> Result<(), PaceInfoError> {
    let first = PaceInfo::new(
        PaceInfo::ID_PACE_DH_IM_AES_CBC_CMAC_256.to_string(),
        2,
        Some(PaceInfo::PARAM_ID_GFP_1024_160),
    )?;
    assert_eq!(
        first.protocol_oid_string(),
        "id-PACE-DH-IM-AES-CBC-CMAC-256"
    );

    let second = PaceInfo::new(
        PaceInfo::ID_PACE_ECDH_IM_3DES_CBC_CBC.to_string(),
        2,
        Some(PaceInfo::PARAM_ID_ECP_NIST_P256_R1),
    )?;
    assert_eq!(second.protocol_oid_string(), "id-PACE-ECDH-IM-3DES-CBC-CBC");
    Ok(())
}

#[test]
fn pace_info_create_from_der_matches_fields() -> Result<(), PaceInfoError> {
    let der = {
        let oid = oid_tlv(PaceInfo::ID_PACE_ECDH_GM_AES_CBC_CMAC_128)?;
        let version = integer_tlv(2);
        let parameter_id = integer_tlv(12);
        let mut body = Vec::new();
        body.extend_from_slice(&oid);
        body.extend_from_slice(&version);
        body.extend_from_slice(&parameter_id);
        tlv(&[0x30], &body)
    };

    let parsed = PaceInfo::create_from_der(&der)?;
    assert_eq!(
        parsed.object_identifier(),
        PaceInfo::ID_PACE_ECDH_GM_AES_CBC_CMAC_128
    );
    assert_eq!(parsed.version(), 2);
    assert_eq!(
        parsed.parameter_id_i32(),
        Some(PaceInfo::PARAM_ID_ECP_NIST_P256_R1)
    );
    Ok(())
}

#[test]
fn pace_info_rejects_an_unregistered_protocol() {
    let invalid = PaceInfo::new("1.2.3".to_string(), 2, Some(12));
    assert!(matches!(
        invalid,
        Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput))
    ));
}
