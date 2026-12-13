// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    AA, CA, PACE, decode, fixtures, info, integer, permissive_strength, set, tlv,
};
use rmrtd_core::security::infos::{
    SecurityInfoErrorReason as Reason, SecurityInfoLocation, SecurityInfoPolicy,
    SecurityInfoRecord, SecurityInfoView, SecurityInfos, SecurityInfosView, StandardDomainRegistry,
};
#[test]
fn algorithm_policy_does_not_change_metadata_identification() -> Result<(), Reason> {
    for signature in [1, 3, 6] {
        let wire = info(
            AA,
            &integer(1)?,
            Some(&tlv(6, &[4, 0, 127, 0, 7, 1, 1, 4, 1, signature])?),
        )?;
        let entry = SecurityInfoView::parse(&wire)?;
        assert_eq!(
            entry.check_algorithms_and_key(SecurityInfoPolicy::default(), &StandardDomainRegistry),
            if signature == 3 {
                Ok(())
            } else {
                Err(Reason::AlgorithmPolicy)
            }
        );
        entry.check_algorithms_and_key(permissive_strength(), &StandardDomainRegistry)?;
    }
    let wire = info(
        &[4, 0, 127, 0, 7, 2, 2, 4, 2, 1],
        &integer(2)?,
        Some(&integer(12)?),
    )?;
    assert_eq!(
        SecurityInfoView::parse(&wire)?
            .check_algorithms_and_key(SecurityInfoPolicy::default(), &StandardDomainRegistry),
        Err(Reason::AlgorithmPolicy)
    );
    let weak = info(PACE, &integer(2)?, Some(&integer(8)?))?;
    assert_eq!(
        SecurityInfoView::parse(&weak)?
            .check_algorithms_and_key(SecurityInfoPolicy::default(), &StandardDomainRegistry),
        Err(Reason::AlgorithmPolicy)
    );
    Ok(())
}
#[test]
fn complete_collection_policy_requires_resolved_keys_and_standard_pace() -> Result<(), Reason> {
    let pace = info(PACE, &integer(2)?, Some(&integer(12)?))?;
    let ca = info(CA, &integer(1)?, Some(&integer(7)?))?;
    let wire = set(&[pace.clone(), ca])?;
    assert_eq!(
        SecurityInfosView::parse(&wire)?.validate_for_use(
            SecurityInfoLocation::Dg14,
            permissive_strength(),
            &StandardDomainRegistry
        ),
        Err(Reason::MissingReference)
    );
    SecurityInfosView::parse(&wire)?.validate_for_use(
        SecurityInfoLocation::CardAccess,
        permissive_strength(),
        &StandardDomainRegistry,
    )?;
    assert_eq!(
        SecurityInfosView::parse(&set(&[])?)?.validate_for_use(
            SecurityInfoLocation::CardAccess,
            permissive_strength(),
            &StandardDomainRegistry
        ),
        Err(Reason::MissingParameter)
    );
    let second = info(PACE, &integer(2)?, Some(&integer(13)?))?;
    let mut entries = vec![pace, second];
    entries.sort();
    entries.reverse();
    let raw = set(&entries)?;
    let received = SecurityInfos::parse(&raw)?;
    assert!(!received.view()?.is_canonical_der());
    let mut policy = permissive_strength();
    policy.require_canonical_set = true;
    assert_eq!(
        received.view()?.validate_for_use(
            SecurityInfoLocation::CardAccess,
            policy,
            &StandardDomainRegistry
        ),
        Err(Reason::Der)
    );
    assert!(SecurityInfosView::parse(&received.encode_canonical()?)?.is_canonical_der());
    Ok(())
}
#[test]
fn cam_binds_the_key_identifier_and_the_actual_domain() -> Result<(), Reason> {
    let cam = info(
        &[4, 0, 127, 0, 7, 2, 2, 4, 6, 2],
        &integer(2)?,
        Some(&integer(12)?),
    )?;
    let absent = set(std::slice::from_ref(&cam))?;
    assert_eq!(
        SecurityInfosView::parse(&absent)?.validate_for_use(
            SecurityInfoLocation::CardAccess,
            permissive_strength(),
            &StandardDomainRegistry
        ),
        Err(Reason::MissingReference)
    );
    for (domain, expected) in [(12, Ok(())), (13, Err(Reason::Agreement))] {
        let fixture = fixtures()?
            .into_iter()
            .find(|f| f.id == domain)
            .ok_or(Reason::Structure)?;
        let spki = tlv(
            0x30,
            &[
                decode(&fixture.algorithm_hex)?,
                tlv(3, &[vec![0], decode(&fixture.public_key_hex)?].concat())?,
            ]
            .concat(),
        )?;
        let key = info(&[4, 0, 127, 0, 7, 2, 2, 1, 2], &spki, Some(&integer(12)?))?;
        let wire = set(&[cam.clone(), key])?;
        assert_eq!(
            SecurityInfosView::parse(&wire)?.validate_for_use(
                SecurityInfoLocation::CardAccess,
                permissive_strength(),
                &StandardDomainRegistry
            ),
            expected
        );
    }
    Ok(())
}
#[test]
fn directory_bytes_are_bounded_protected_and_opaque() -> Result<(), Reason> {
    let data = [0x61, 3, 1, 2, 3];
    let octets = tlv(4, &data)?;
    let oid = [0x67, 0x81, 8, 1, 1, 13];
    let owner = SecurityInfoRecord::new(&oid, &octets, None)?;
    assert_eq!(owner.view()?.required(), octets);
    assert!(format!("{owner:?}").contains("REDACTED"));
    assert_eq!(
        SecurityInfoRecord::parse(&info(&oid, &octets, Some(&integer(1)?))?).err(),
        Some(Reason::Structure)
    );
    assert!(SecurityInfoRecord::parse(&info(&oid, &tlv(4, &vec![0; 4097])?, None)?).is_err());
    Ok(())
}
