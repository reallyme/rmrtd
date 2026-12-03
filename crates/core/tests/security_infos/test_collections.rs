// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{AA, CA, PACE, info, integer, set, tlv};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::security::infos::{
    MAX_SECURITY_INFOS_BYTES, SecurityInfoErrorReason as Reason, SecurityInfoLocation,
    SecurityInfoPolicy, SecurityInfoRecord, SecurityInfoView, SecurityInfos, SecurityInfosView,
    StandardDomainRegistry,
};
use zeroize::Zeroize;
#[test]
fn malformed_known_entries_fail_and_unknown_entries_remain_explicit() -> Result<(), Reason> {
    let valid = info(PACE, &integer(2)?, Some(&integer(12)?))?;
    let invalid = info(PACE, &integer(1)?, None)?;
    assert_eq!(
        SecurityInfosView::parse(&set(&[valid.clone(), invalid])?).err(),
        Some(Reason::Version)
    );
    let unknown = info(&[42, 3, 4], &integer(7)?, None)?;
    let wire = set(&[valid, unknown])?;
    let group = SecurityInfos::parse(&wire)?;
    assert_eq!(group.view()?.unknown_count(), 1);
    assert_eq!(group.encode_lds()?.as_slice(), wire);
    assert_eq!(
        group.view()?.validate_for_use(
            SecurityInfoLocation::CardAccess,
            SecurityInfoPolicy::default(),
            &StandardDomainRegistry
        ),
        Err(Reason::UnknownProtocol)
    );
    Ok(())
}
#[test]
fn exact_duplicates_normalize_once_and_conflicting_identifiers_fail() -> Result<(), Reason> {
    let ca1 = info(CA, &integer(1)?, Some(&integer(7)?))?;
    let ca2 = info(CA, &integer(2)?, Some(&integer(7)?))?;
    let wire = set(&[ca1.clone(), ca1.clone()])?;
    let group = SecurityInfos::parse(&wire)?;
    assert_eq!(group.view()?.entries().len(), 1);
    assert!(group.view()?.is_canonical_der());
    assert_eq!(group.encode_lds()?.as_slice(), wire);
    assert_eq!(
        group.encode_canonical()?.as_slice(),
        set(std::slice::from_ref(&ca1))?
    );
    assert_eq!(
        SecurityInfos::parse(&set(&[ca1, ca2])?).err(),
        Some(Reason::DuplicateIdentifier)
    );
    Ok(())
}
#[test]
fn canonical_set_encoding_does_not_replace_received_hash_input() -> Result<(), Reason> {
    let aa = info(
        AA,
        &integer(1)?,
        Some(&tlv(6, &[4, 0, 127, 0, 7, 1, 1, 4, 1, 3])?),
    )?;
    let pace = info(PACE, &integer(2)?, Some(&integer(12)?))?;
    let mut sorted = vec![aa, pace];
    sorted.sort();
    let expected = set(&sorted)?;
    sorted.reverse();
    let received = set(&sorted)?;
    let group = SecurityInfos::parse(&received)?;
    assert_ne!(received, expected);
    assert_eq!(group.encode_lds()?.as_slice(), received);
    assert_eq!(group.encode_canonical()?.as_slice(), expected);
    let entries = sorted
        .iter()
        .map(|raw| SecurityInfoRecord::parse(raw))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(SecurityInfos::new(&entries)?.raw(), expected);
    Ok(())
}
#[test]
fn every_truncation_and_byte_count_boundary_is_bounded() -> Result<(), Reason> {
    let entry = info(PACE, &integer(2)?, Some(&integer(12)?))?;
    let wire = set(std::slice::from_ref(&entry))?;
    for cut in 0..wire.len() {
        assert!(SecurityInfosView::parse(&wire[..cut]).is_err());
    }
    for cut in 0..entry.len() {
        assert!(SecurityInfoView::parse(&entry[..cut]).is_err());
    }
    let sixty_four = vec![entry.clone(); 64];
    SecurityInfosView::parse(&set(&sixty_four)?)?;
    assert_eq!(
        SecurityInfosView::parse(&set(&vec![entry; 65])?).err(),
        Some(Reason::Der)
    );
    assert_eq!(
        SecurityInfos::parse(&vec![
            0;
            MAX_SECURITY_INFOS_BYTES
                .checked_add(1)
                .ok_or(Reason::Arithmetic)?
        ])
        .err(),
        Some(Reason::Size)
    );
    Ok(())
}
#[test]
fn protected_owners_clones_and_erasure_never_render_chip_values() -> Result<(), Reason> {
    fn erasing<T: zeroize::ZeroizeOnDrop>() {}
    erasing::<SecurityInfos>();
    erasing::<SecurityInfoRecord>();
    erasing::<rmrtd_core::security::CardAccess>();
    let wire = info(PACE, &integer(2)?, Some(&integer(12)?))?;
    let mut owner = SecurityInfoRecord::parse(&wire)?;
    let cloned = owner.clone();
    owner.zeroize();
    assert_eq!(owner.view().err(), Some(Reason::Der));
    assert_eq!(cloned.raw(), wire);
    assert_eq!(format!("{cloned:?}"), "SecurityInfoRecord([REDACTED])");
    Ok(())
}
proptest::proptest! {
    #[test]
    fn hostile_security_information_never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)) {
        let _=SecurityInfoView::parse(&data);let _=SecurityInfosView::parse(&data);let _=SecurityInfos::parse(&data);let _=rmrtd_core::security::CardAccess::parse(&data);
    }
}
