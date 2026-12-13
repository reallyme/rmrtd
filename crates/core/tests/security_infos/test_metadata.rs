// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{AA, CA, PACE, TA, info, integer, tlv};
use rmrtd_core::security::infos::{
    Agreement, Mapping, SecurityInfoErrorReason as Reason, SecurityInfoView, SecurityProtocol,
    StandardDomain, SymmetricSuite,
};
#[test]
fn all_pace_and_ca_oid_branches_have_precise_typed_algorithm_mappings() -> Result<(), Reason> {
    let mut recognized = 0_usize;
    for family in [3, 4] {
        for branch in 0..=255 {
            for suite in 0..=5 {
                let oid = [4, 0, 127, 0, 7, 2, 2, family, branch, suite];
                let protocol = SecurityProtocol::from_oid(&oid);
                let valid = if family == 3 {
                    (1..=2).contains(&branch) && (1..=4).contains(&suite)
                } else {
                    matches!(branch, 1..=4 | 6)
                        && (1..=4).contains(&suite)
                        && (branch != 6 || suite != 1)
                };
                assert_eq!(protocol != SecurityProtocol::Unknown, valid);
                if valid {
                    recognized = recognized.checked_add(1).ok_or(Reason::Arithmetic)?;
                    let agreement = if branch == 1 || family == 4 && branch == 3 {
                        Agreement::Dh
                    } else {
                        Agreement::Ecdh
                    };
                    assert_eq!(protocol.agreement(), Some(agreement));
                    let typed = protocol.suite().ok_or(Reason::Structure)?;
                    assert_eq!(
                        typed.key_bits(),
                        if suite <= 2 {
                            128
                        } else if suite == 3 {
                            192
                        } else {
                            256
                        }
                    );
                    assert_eq!(typed.sha256_kdf(), suite >= 3);
                }
            }
        }
    }
    assert_eq!(recognized, 27);
    assert_eq!(
        SecurityProtocol::from_oid(PACE).suite(),
        Some(SymmetricSuite::Aes128)
    );
    Ok(())
}
#[test]
fn protocol_versions_are_unsigned_and_not_merely_advisory() -> Result<(), Reason> {
    let signature = tlv(6, &[4, 0, 127, 0, 7, 1, 1, 4, 1, 3])?;
    for version in 0..=255 {
        for (oid, valid, optional) in [
            (AA, version == 1, Some(signature.as_slice())),
            (TA, matches!(version, 1 | 2), None),
            (PACE, version == 2, None),
            (CA, matches!(version, 1 | 2), None),
        ] {
            let wire = info(oid, &integer(version)?, optional)?;
            assert_eq!(
                SecurityInfoView::parse(&wire).err(),
                if valid { None } else { Some(Reason::Version) }
            );
        }
    }
    Ok(())
}
#[test]
fn exact_field_counts_and_tags_prevent_partial_security_assertions() -> Result<(), Reason> {
    let mut body = tlv(6, PACE)?;
    body.extend_from_slice(&integer(2)?);
    body.extend_from_slice(&integer(12)?);
    body.extend_from_slice(&integer(99)?);
    assert_eq!(
        SecurityInfoView::parse(&tlv(0x30, &body)?).err(),
        Some(Reason::Structure)
    );
    assert_eq!(
        SecurityInfoView::parse(&info(PACE, &tlv(4, &[2])?, None)?).err(),
        Some(Reason::Version)
    );
    assert_eq!(
        SecurityInfoView::parse(&info(PACE, &integer(2)?, Some(&tlv(4, &[12])?))?).err(),
        Some(Reason::Identifier)
    );
    for value in [vec![], vec![0, 2], vec![255]] {
        assert!(SecurityInfoView::parse(&info(PACE, &tlv(2, &value)?, None)?).is_err());
    }
    assert_eq!(
        SecurityInfoView::parse(&info(PACE, &integer(2)?, Some(&integer(u32::MAX)?))?).err(),
        Some(Reason::Identifier)
    );
    Ok(())
}
#[test]
fn standardized_parameter_ids_are_typed_and_agreement_checked() -> Result<(), Reason> {
    for id in 0..=255 {
        let actual = StandardDomain::from_id(id);
        assert_eq!(actual.is_ok(), matches!(id,0..=2|8..=18));
    }
    assert_eq!(
        StandardDomain::from_id(12)?.check(Agreement::Dh, Mapping::Generic),
        Err(Reason::Agreement)
    );
    assert_eq!(
        StandardDomain::from_id(10)?.check(Agreement::Ecdh, Mapping::Integrated),
        Err(Reason::Parameter)
    );
    for id in 0..32 {
        let result =
            SecurityInfoView::parse(&info(PACE, &integer(2)?, Some(&integer(id)?))?).map(|_| ());
        assert_eq!(
            result,
            if (8..=18).contains(&id) {
                Ok(())
            } else if id <= 2 {
                Err(Reason::Agreement)
            } else {
                Err(Reason::Parameter)
            }
        );
    }
    let cam = [4, 0, 127, 0, 7, 2, 2, 4, 6, 2];
    assert_eq!(
        SecurityInfoView::parse(&info(&cam, &integer(2)?, None)?).err(),
        Some(Reason::MissingParameter)
    );
    Ok(())
}
#[test]
fn all_aa_signature_codes_have_an_explicit_disposition() -> Result<(), Reason> {
    for code in 0..=255 {
        let mut oid = vec![4, 0, 127, 0, 7, 1, 1, 4, 1];
        if code >= 128 {
            oid.push(0x81);
        }
        oid.push(code & 127);
        let signature = tlv(6, &oid)?;
        assert_eq!(
            SecurityInfoView::parse(&info(AA, &integer(1)?, Some(&signature))?).err(),
            if (1..=6).contains(&code) {
                None
            } else {
                Some(Reason::Signature)
            }
        );
    }
    assert_eq!(
        SecurityInfoView::parse(&info(AA, &integer(1)?, None)?).err(),
        Some(Reason::Signature)
    );
    Ok(())
}
#[test]
fn cvca_file_reference_has_exact_sizes_unsigned_fid_and_valid_sfi() -> Result<(), Reason> {
    for sfi in 0..=255 {
        let body = [tlv(4, &[0xfe, 0xdc])?, tlv(4, &[sfi])?].concat();
        let wire = info(TA, &integer(1)?, Some(&tlv(0x30, &body)?))?;
        let result = SecurityInfoView::parse(&wire);
        if (1..=30).contains(&sfi) {
            let view = result?;
            let reference = view.file_reference()?.ok_or(Reason::FileReference)?;
            assert_eq!(reference.file_id(), 0xfedc);
            assert_eq!(reference.short_file_id(), Some(sfi));
        } else {
            assert_eq!(result.err(), Some(Reason::FileReference));
        }
    }
    let file = tlv(0x30, &tlv(4, &[1, 0x1c])?)?;
    let wire = info(TA, &integer(1)?, Some(&file))?;
    assert_eq!(
        SecurityInfoView::parse(&wire)?
            .file_reference()?
            .ok_or(Reason::FileReference)?
            .short_file_id(),
        None
    );
    assert_eq!(
        SecurityInfoView::parse(&info(TA, &integer(2)?, Some(&file))?).err(),
        Some(Reason::FileReference)
    );
    Ok(())
}
