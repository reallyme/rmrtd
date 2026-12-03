// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::TestResult;
use proptest::prelude::{ProptestConfig, prop_assert_eq, proptest};
use rmrtd_core::card_io::{CardErrorReason as R, FragmentCache, MAX_CARD_FILE_BYTES};
#[test]
fn fragment_overlaps_merge_without_fabricating_holes_or_changing_conflicts() -> TestResult {
    let mut cache = FragmentCache::new(16)?;
    cache.insert(4, &[4, 5, 6, 7])?;
    cache.insert(0, &[0, 1])?;
    cache.insert(6, &[6, 7, 8, 9])?;
    assert_eq!(cache.buffered_bytes(), 8);
    assert_eq!(cache.high_water(), 10);
    assert_eq!(cache.get(0, 10).err(), Some(R::CacheMiss));
    let hole = cache
        .missing(0, 12)?
        .ok_or(super::support::TestError::Fixture)?;
    assert_eq!((hole.offset(), hole.length()), (2, 2));
    assert_eq!(cache.insert(3, &[3, 99, 5]), Err(R::CacheConflict));
    assert_eq!(cache.get(3, 1).err(), Some(R::CacheMiss));
    cache.insert(2, &[2, 3])?;
    assert_eq!(cache.get(0, 10)?, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    cache.clear();
    assert_eq!(cache.len(), 16);
    assert_eq!(cache.buffered_bytes(), 0);
    assert_eq!(cache.high_water(), 0);
    assert_eq!(cache.get(0, 1).err(), Some(R::CacheMiss));
    Ok(())
}
#[test]
fn fragment_merge_is_atomic_and_ranges_are_checked() -> TestResult {
    let mut a = FragmentCache::new(4)?;
    let mut b = FragmentCache::new(4)?;
    a.insert(2, &[2])?;
    b.insert(0, &[0, 1, 99])?;
    assert_eq!(a.merge_from(&b), Err(R::CacheConflict));
    assert_eq!(a.buffered_bytes(), 1);
    assert_eq!(a.insert(usize::MAX, &[1]), Err(R::Arithmetic));
    assert_eq!(a.insert(4, &[1]), Err(R::Bounds));
    assert!(a.get(4, 0)?.is_empty());
    assert_eq!(
        FragmentCache::new(MAX_CARD_FILE_BYTES.checked_add(1).ok_or(R::Arithmetic)?).err(),
        Some(R::Limits)
    );
    let mut c = FragmentCache::new(4)?;
    c.insert(0, &[0, 1, 2, 3])?;
    a.merge_from(&c)?;
    assert_eq!(a.get(0, 4)?, &[0, 1, 2, 3]);
    Ok(())
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn arbitrary_insertions_match_an_independent_presence_model(rows in proptest::collection::vec((0usize..64,0usize..64),0..80)) {
        let mut cache=FragmentCache::new(64)?;let data:Vec<u8>=(0u8..64).collect();let mut model=[false;64];
        for (offset,size) in rows {
            let end=offset.checked_add(size).ok_or(R::Arithmetic)?.min(64);cache.insert(offset,&data[offset..end])?;model[offset..end].fill(true);
            prop_assert_eq!(cache.buffered_bytes(),model.iter().filter(|v|**v).count());
            for (index,covered) in model.iter().enumerate() {prop_assert_eq!(cache.get(index,1).is_ok(),*covered);}
        }
    }
}
