// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{integer_tlv, oid_tlv, tlv};
use rmrtd_core::errors::{ErrorReason, SecurityInfoErrorReason as Reason};
use rmrtd_core::security::infos::{Agreement, MAX_SECURITY_INFO_BYTES};
use rmrtd_core::{
    PaceCipherAlgorithm as Cipher, PaceDigestAlgorithm as Digest, PaceInfo, PaceInfoError,
    PaceKeyAgreementAlgorithm as KeyAgreement, PaceMappingType as Mapping,
};

#[test]
fn protocol_namespace_resolves_every_assigned_algorithm_combination() -> Result<(), PaceInfoError> {
    // ICAO Doc 9303-11 9.2.3 defines these branch/suite assignments.
    // The KDF expectations come independently from 9.7.1.1–9.7.1.2.
    let branches = [
        (1, KeyAgreement::Dh, Mapping::Gm, 1),
        (2, KeyAgreement::Ecdh, Mapping::Gm, 12),
        (3, KeyAgreement::Dh, Mapping::Im, 1),
        (4, KeyAgreement::Ecdh, Mapping::Im, 12),
        (6, KeyAgreement::Ecdh, Mapping::Cam, 12),
    ];
    let suites = [
        (1, Cipher::DesEde, Digest::Sha1, 128),
        (2, Cipher::Aes, Digest::Sha1, 128),
        (3, Cipher::Aes, Digest::Sha256, 192),
        (4, Cipher::Aes, Digest::Sha256, 256),
    ];
    for (branch, agreement, mapping, parameter) in branches {
        for (suite, cipher, digest, bits) in suites {
            let oid = format!("0.4.0.127.0.7.2.2.4.{branch}.{suite}");
            if branch == 6 && suite == 1 {
                assert!(!PaceInfo::check_required_identifier(&oid));
                continue;
            }
            let info = PaceInfo::new(oid.clone(), 2, Some(parameter))?;
            assert_eq!(info.mapping_type()?, mapping);
            assert_eq!(info.key_agreement_algorithm()?, agreement);
            assert_eq!(info.cipher_algorithm()?, cipher);
            assert_eq!(info.digest_algorithm()?, digest);
            assert_eq!(info.key_length()?, bits);
            assert_eq!(PaceInfo::to_mapping_type(&oid)?, mapping);
            assert_eq!(PaceInfo::to_key_agreement_algorithm(&oid)?, agreement);
            assert_eq!(PaceInfo::to_cipher_algorithm(&oid)?, cipher);
            assert_eq!(PaceInfo::to_digest_algorithm(&oid)?, digest);
            assert_eq!(PaceInfo::to_key_length(&oid)?, bits);
        }
    }
    Ok(())
}

#[test]
fn protocol_helpers_reject_aliases_unassigned_arcs_and_oversized_text() {
    const OVERSIZED_OID_BYTES: usize = 65_536;
    let oversized = "0".repeat(OVERSIZED_OID_BYTES);
    let invalid = [
        "",
        "0.4.0.127.0.7.2.2.4",
        "0.4.0.127.0.7.2.2.4.5.2",
        "0.4.0.127.0.7.2.2.4.6.1",
        "0.4.0.127.0.7.2.2.4.6.5",
        "0.4.0.127.0.7.2.2.4.02.2",
        "0.4.0.127.0.7.2.2.4.+2.2",
        "0.4.0.127.0.7.2.2.4.2.2.0",
        "0.4.0.127.0.7.2.2.4.2.2 ",
        " 0.4.0.127.0.7.2.2.4.2.2",
        "0.4.0.127.0.7.2.2.4.2.2\0",
        "0.4.0.127.0.7.2.2.4.２.2",
        oversized.as_str(),
    ];
    for oid in invalid {
        assert!(matches!(
            PaceInfo::to_mapping_type(oid),
            Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput))
        ));
        assert!(matches!(
            PaceInfo::to_cipher_algorithm(oid),
            Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput))
        ));
        assert!(matches!(
            PaceInfo::to_digest_algorithm(oid),
            Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput))
        ));
        assert!(matches!(
            PaceInfo::to_key_length(oid),
            Err(PaceInfoError::InvalidData(ErrorReason::InvalidInput))
        ));
        assert!(matches!(
            PaceInfo::to_key_agreement_algorithm(oid),
            Err(PaceInfoError::UnsupportedAgreementAlgorithm(
                ErrorReason::InvalidInput
            ))
        ));
    }
}

#[test]
fn standardized_domain_resolution_preserves_reference_dispositions() -> Result<(), PaceInfoError> {
    let protocol = PaceInfo::ID_PACE_ECDH_GM_AES_CBC_CMAC_128;
    for version in [i32::MIN, -1, 0, 1, 3, i32::MAX] {
        assert!(matches!(
            PaceInfo::new(protocol.to_owned(), version, Some(12)),
            Err(PaceInfoError::Validation(Reason::Version))
        ));
    }
    let registered = PaceInfo::new(protocol.to_owned(), 2, Some(12))?;
    let domain = registered.standard_domain()?;
    assert_eq!(domain.id(), 12);
    assert_eq!(domain.bits(), 256);
    assert_eq!(domain.agreement(), Agreement::Ecdh);

    let absent = PaceInfo::new(protocol.to_owned(), 2, None)?;
    assert!(matches!(
        absent.standard_domain(),
        Err(PaceInfoError::Validation(Reason::MissingParameter))
    ));
    for explicit in [32, i32::MAX] {
        let info = PaceInfo::new(protocol.to_owned(), 2, Some(explicit))?;
        assert_eq!(info.parameter_id_i32(), Some(explicit));
        assert!(matches!(
            info.standard_domain(),
            Err(PaceInfoError::Validation(Reason::Parameter))
        ));
    }
    for reserved in [3, 7, 19, 31] {
        assert!(matches!(
            PaceInfo::new(protocol.to_owned(), 2, Some(reserved)),
            Err(PaceInfoError::Validation(Reason::Parameter))
        ));
    }
    assert!(matches!(
        PaceInfo::new(protocol.to_owned(), 2, Some(-1)),
        Err(PaceInfoError::Validation(Reason::Identifier))
    ));
    assert!(matches!(
        PaceInfo::new(
            PaceInfo::ID_PACE_DH_GM_AES_CBC_CMAC_128.to_owned(),
            2,
            Some(12)
        ),
        Err(PaceInfoError::Validation(Reason::Agreement))
    ));
    assert!(matches!(
        PaceInfo::new(
            PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_128.to_owned(),
            2,
            Some(10)
        ),
        Err(PaceInfoError::Validation(Reason::Parameter))
    ));
    assert!(matches!(
        PaceInfo::new(
            PaceInfo::ID_PACE_ECDH_CAM_AES_CBC_CMAC_128.to_owned(),
            2,
            None
        ),
        Err(PaceInfoError::Validation(Reason::MissingParameter))
    ));
    Ok(())
}

#[test]
fn owned_der_adapter_uses_the_bounded_metadata_parser() -> Result<(), PaceInfoError> {
    let oid = oid_tlv(PaceInfo::ID_PACE_ECDH_GM_AES_CBC_CMAC_128)?;
    let mut fields = oid;
    fields.extend_from_slice(&integer_tlv(2));
    fields.extend_from_slice(&integer_tlv(12));
    let encoded = tlv(&[0x30], &fields);
    let parsed = PaceInfo::create_from_der(&encoded)?;
    assert_eq!(parsed.standard_domain()?.id(), 12);
    assert_eq!(parsed.cipher_algorithm()?, Cipher::Aes);

    fields.extend_from_slice(&integer_tlv(0));
    assert!(matches!(
        PaceInfo::create_from_der(&tlv(&[0x30], &fields)),
        Err(PaceInfoError::Validation(Reason::Structure))
    ));
    let mut trailing = encoded;
    trailing.push(0);
    assert!(matches!(
        PaceInfo::create_from_der(&trailing),
        Err(PaceInfoError::Validation(Reason::Der))
    ));
    let oversized_length = MAX_SECURITY_INFO_BYTES
        .checked_add(1)
        .ok_or(PaceInfoError::Validation(Reason::Size))?;
    assert!(matches!(
        PaceInfo::create_from_der(&vec![0; oversized_length]),
        Err(PaceInfoError::Validation(Reason::Size))
    ));
    Ok(())
}
