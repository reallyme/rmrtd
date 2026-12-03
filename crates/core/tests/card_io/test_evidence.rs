// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::TestResult;
use rmrtd_core::card_io::{
    CardErrorReason as R, EvidenceSource, EvidenceSourceErrorReason as S, EvidenceStore,
};
use std::{cell::RefCell, rc::Rc};
struct Source {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    position: usize,
    chunk: usize,
    reported: Option<usize>,
    calls: Rc<RefCell<(usize, usize)>>,
}
impl zeroize::ZeroizeOnDrop for Source {}
impl EvidenceSource for Source {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, S> {
        self.calls.borrow_mut().0 += 1;
        if let Some(n) = self.reported {
            return Ok(n);
        }
        let n = out
            .len()
            .min(self.chunk)
            .min(self.bytes.len().checked_sub(self.position).ok_or(S::Read)?);
        let end = self.position.checked_add(n).ok_or(S::Read)?;
        out.get_mut(..n)
            .ok_or(S::Read)?
            .copy_from_slice(self.bytes.get(self.position..end).ok_or(S::Read)?);
        self.position = end;
        Ok(n)
    }
    fn close(&mut self) -> Result<(), S> {
        self.calls.borrow_mut().1 += 1;
        Ok(())
    }
}
fn source(bytes: &[u8], chunk: usize) -> Source {
    Source {
        bytes: zeroize::Zeroizing::new(bytes.to_vec()),
        position: 0,
        chunk,
        reported: None,
        calls: Rc::new(RefCell::new((0, 0))),
    }
}
#[test]
fn independent_cursors_share_one_forward_carrier_and_skip_cache_every_byte() -> TestResult {
    let data: Vec<u8> = (0u8..30).collect();
    let src = source(&data, 3);
    let calls = src.calls.clone();
    let store = EvidenceStore::new(src, 30)?;
    let mut a = store.cursor();
    let mut b = a.fork()?;
    a.skip(17)?;
    let mut out = [0; 4];
    assert_eq!(a.read(&mut out)?, 4);
    assert_eq!(out, [17, 18, 19, 20]);
    assert_eq!(b.position(), 0);
    assert_eq!(b.available()?, 21);
    assert_eq!(store.buffered_bytes()?, 21);
    let reads = calls.borrow().0;
    assert_eq!(b.read(&mut out)?, 4);
    assert_eq!(out, [0, 1, 2, 3]);
    assert_eq!(calls.borrow().0, reads);
    a.close();
    b.seek(29)?;
    assert_eq!(b.read(&mut out)?, 1);
    assert_eq!(out[0], 29);
    assert_eq!(b.read(&mut out)?, 0);
    assert_eq!(b.position(), 30);
    store.close()?;
    assert_eq!(b.read(&mut out), Err(R::Closed));
    assert_eq!(store.buffered_bytes()?, 0);
    assert_eq!(calls.borrow().1, 1);
    Ok(())
}
#[test]
fn mark_limit_reset_seek_negative_skip_and_eof_are_explicit() -> TestResult {
    let store = EvidenceStore::new(source(&[1, 2, 3, 4, 5], 1), 5)?;
    let mut cursor = store.cursor();
    let mut out = [0; 2];
    assert_eq!(cursor.reset(), Err(R::Mark));
    assert_eq!(cursor.skip(-1)?, 0);
    assert_eq!(cursor.position(), 0);
    cursor.mark(2)?;
    assert_eq!(cursor.read(&mut out)?, 2);
    cursor.reset()?;
    assert_eq!(cursor.position(), 0);
    cursor.seek(3)?;
    assert_eq!(cursor.reset(), Err(R::Mark));
    assert_eq!(cursor.seek(6), Err(R::Bounds));
    assert_eq!(cursor.skip(i64::MAX)?, 2);
    assert_eq!(cursor.read(&mut [])?, 0);
    assert_eq!(cursor.position(), 5);
    cursor.close();
    assert_eq!(cursor.read(&mut []), Err(R::Closed));
    Ok(())
}
#[test]
fn truncated_and_impossible_carrier_counts_destroy_the_shared_cache() -> TestResult {
    for reported in [None, Some(usize::MAX)] {
        let mut src = source(&[1, 2], 1);
        src.reported = reported;
        let calls = src.calls.clone();
        let store = EvidenceStore::new(src, 3)?;
        let mut cursor = store.cursor();
        let mut out = [0xa5; 3];
        let error = cursor
            .read(&mut out)
            .err()
            .ok_or(super::support::TestError::Fixture)?;
        assert_eq!(
            error,
            if reported.is_some() {
                R::Bounds
            } else {
                R::Truncated
            }
        );
        assert_eq!(out, [0xa5; 3]);
        assert_eq!(store.buffered_bytes()?, 0);
        assert_eq!(cursor.position(), 0);
        assert_eq!(calls.borrow().1, 1);
        assert_eq!(cursor.read(&mut out), Err(R::Closed));
    }
    Ok(())
}

#[test]
fn fetch_budget_and_constructor_rejection_close_sources_and_erase_partial_cache() -> TestResult {
    let src = source(&vec![1; 1100], 1);
    let calls = src.calls.clone();
    let store = EvidenceStore::new(src, 1100)?;
    let mut cursor = store.cursor();
    let mut out = [0xa5; 1100];
    assert_eq!(cursor.read(&mut out), Err(R::Budget));
    assert_eq!(out, [0xa5; 1100]);
    assert_eq!(store.buffered_bytes()?, 0);
    assert_eq!(calls.borrow().1, 1);
    let src = source(&[1], 1);
    let calls = src.calls.clone();
    assert_eq!(
        EvidenceStore::new(
            src,
            rmrtd_core::card_io::MAX_CARD_FILE_BYTES
                .checked_add(1)
                .ok_or(R::Arithmetic)?
        )
        .err(),
        Some(R::Limits)
    );
    assert_eq!(calls.borrow().1, 1);
    Ok(())
}
