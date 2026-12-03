// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{EfdirInfo, SecurityInfoError};

#[test]
fn efdir_info_exposes_expected_protocol_identifiers() -> Result<(), SecurityInfoError> {
    let info = EfdirInfo::new(&[0x61, 0x03, 0x4F, 0x01, 0x41])?;
    assert_eq!(info.object_identifier(), "2.23.136.1.1.13");
    assert_eq!(info.protocol_oid_string(), "id-EFDIR");
    Ok(())
}

#[test]
fn efdir_info_der_sequence_matches_expected_structure() -> Result<(), SecurityInfoError> {
    let info = EfdirInfo::new(&[0x61, 0x03, 0x4F, 0x01, 0x41])?;
    let der = info.der_sequence()?;
    assert_eq!(
        der,
        vec![
            0x30, 0x0F, // SEQUENCE (15 bytes)
            0x06, 0x06, 0x67, 0x81, 0x08, 0x01, 0x01, 0x0D, // OID 2.23.136.1.1.13
            0x04, 0x05, 0x61, 0x03, 0x4F, 0x01, 0x41, // OCTET STRING EF.DIR
        ]
    );
    Ok(())
}

#[test]
fn efdir_info_preserves_present_empty_octet_string() -> Result<(), SecurityInfoError> {
    let info = EfdirInfo::new(&[])?;
    assert!(info.efdir().is_empty());
    let der = info.der_sequence()?;
    assert_eq!(
        der,
        vec![
            0x30, 0x0A, // SEQUENCE (10 bytes)
            0x06, 0x06, 0x67, 0x81, 0x08, 0x01, 0x01, 0x0D, // OID
            0x04, 0x00, // empty OCTET STRING
        ]
    );
    Ok(())
}

#[test]
fn directory_evidence_is_bounded_independently_owned_and_exactly_decoded()
-> Result<(), SecurityInfoError> {
    use rmrtd_core::SecurityInfo;
    use rmrtd_core::errors::{ErrorReason, SecurityInfoErrorReason as R};
    use rmrtd_core::security::infos::{MAX_DIRECTORY_BYTES, SecurityInfoView, SecurityProtocol};
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    clears::<EfdirInfo>();
    let mut input = zeroize::Zeroizing::new(vec![0x61; MAX_DIRECTORY_BYTES]);
    let owner = EfdirInfo::new(&input)?;
    input.fill(0);
    assert!(owner.efdir().iter().all(|byte| *byte == 0x61));
    let encoded = owner.der_sequence()?;
    assert_eq!(
        SecurityInfoView::parse(&encoded)?.protocol(),
        SecurityProtocol::Directory
    );
    let Some(SecurityInfo::EfdirInfo(decoded)) = SecurityInfo::parse(&encoded)? else {
        return Err(SecurityInfoError::InvalidStructure(
            ErrorReason::StructuralViolation,
        ));
    };
    assert_eq!(decoded.efdir(), owner.efdir());
    drop(owner);
    assert_eq!(decoded.efdir().len(), MAX_DIRECTORY_BYTES);
    let oversized = zeroize::Zeroizing::new(vec![
        0;
        MAX_DIRECTORY_BYTES
            .checked_add(1)
            .ok_or(R::Arithmetic)?
    ]);
    assert!(matches!(
        EfdirInfo::new(&oversized),
        Err(SecurityInfoError::Validation(R::Size))
    ));
    Ok(())
}
