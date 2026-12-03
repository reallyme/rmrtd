// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::cache::allocate;
use super::{CardErrorReason as R, EvidenceSourceErrorReason, FragmentCache};
use std::cell::RefCell;
use zeroize::{Zeroize, Zeroizing};
const FETCH_BYTES: usize = 65_536;
const MAX_FETCH_STEPS: usize = 1024;
pub trait EvidenceSource: zeroize::ZeroizeOnDrop {
    /// Sequential, bounded read: zero means EOF, never pending/would-block.
    /// Returned counts include only initialized bytes; short reads are allowed.
    fn read(&mut self, output: &mut [u8]) -> Result<usize, EvidenceSourceErrorReason>;
    fn close(&mut self) -> Result<(), EvidenceSourceErrorReason>;
}
struct State<S: EvidenceSource> {
    source: Option<S>,
    cache: FragmentCache,
    carrier: usize,
    closed: bool,
}
impl<S: EvidenceSource> State<S> {
    fn close(&mut self) -> Result<(), R> {
        self.closed = true;
        self.cache.clear();
        self.carrier.zeroize();
        if let Some(mut source) = self.source.take() {
            source.close()?;
        }
        Ok(())
    }
    fn fetch(&mut self, end: usize) -> Result<(), R> {
        let mut steps = 0usize;
        while self.carrier < end {
            steps = steps.checked_add(1).ok_or(R::Arithmetic)?;
            if steps > MAX_FETCH_STEPS {
                return Err(R::Budget);
            }
            let length = end
                .checked_sub(self.carrier)
                .ok_or(R::Arithmetic)?
                .min(FETCH_BYTES);
            let mut staging = Zeroizing::new(allocate(length)?);
            let count = self.source.as_mut().ok_or(R::Closed)?.read(&mut staging)?;
            if count == 0 {
                return Err(R::Truncated);
            }
            if count > staging.len() {
                return Err(R::Bounds);
            }
            self.cache
                .insert(self.carrier, staging.get(..count).ok_or(R::Bounds)?)?;
            self.carrier = self.carrier.checked_add(count).ok_or(R::Arithmetic)?;
        }
        Ok(())
    }
}
impl<S: EvidenceSource> Drop for State<S> {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
/// One erasing owner with independent borrowed cursors. Fallible borrowing
/// serializes carrier access; borrowed cursors cannot be sent between threads.
///
/// ```compile_fail
/// use rmrtd_core::card_io::{EvidenceSource,EvidenceStore};
/// fn outlive<S:EvidenceSource>(store:EvidenceStore<S>) { let cursor=store.cursor(); drop(store); drop(cursor); }
/// ```
pub struct EvidenceStore<S: EvidenceSource> {
    state: RefCell<State<S>>,
    length: usize,
}
impl<S: EvidenceSource> EvidenceStore<S> {
    pub fn new(mut source: S, length: usize) -> Result<Self, R> {
        let cache = match FragmentCache::new(length) {
            Ok(cache) => cache,
            Err(reason) => {
                let _ = source.close();
                return Err(reason);
            }
        };
        Ok(Self {
            state: RefCell::new(State {
                source: Some(source),
                cache,
                carrier: 0,
                closed: false,
            }),
            length,
        })
    }
    pub fn cursor(&self) -> EvidenceCursor<'_, S> {
        EvidenceCursor {
            store: self,
            position: 0,
            mark: None,
            closed: false,
        }
    }
    pub fn len(&self) -> usize {
        self.length
    }
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }
    pub fn close(&self) -> Result<(), R> {
        self.state
            .try_borrow_mut()
            .map_err(|_| R::Borrowed)?
            .close()
    }
    pub fn buffered_bytes(&self) -> Result<usize, R> {
        Ok(self
            .state
            .try_borrow()
            .map_err(|_| R::Borrowed)?
            .cache
            .buffered_bytes())
    }
}
impl<S: EvidenceSource> zeroize::ZeroizeOnDrop for EvidenceStore<S> {}
impl<S: EvidenceSource> Drop for EvidenceStore<S> {
    fn drop(&mut self) {
        self.length.zeroize();
    }
}
pub struct EvidenceCursor<'a, S: EvidenceSource> {
    store: &'a EvidenceStore<S>,
    position: usize,
    mark: Option<(usize, usize)>,
    closed: bool,
}
impl<'a, S: EvidenceSource> EvidenceCursor<'a, S> {
    fn check(&self) -> Result<(), R> {
        if self.closed
            || self
                .store
                .state
                .try_borrow()
                .map_err(|_| R::Borrowed)?
                .closed
        {
            return Err(R::Closed);
        }
        Ok(())
    }
    pub fn position(&self) -> usize {
        self.position
    }
    pub fn read(&mut self, output: &mut [u8]) -> Result<usize, R> {
        self.check()?;
        let count = output
            .len()
            .min(
                self.store
                    .length
                    .checked_sub(self.position)
                    .ok_or(R::Bounds)?,
            )
            .min(FETCH_BYTES);
        if count == 0 {
            return Ok(0);
        }
        let end = self.position.checked_add(count).ok_or(R::Arithmetic)?;
        let mut state = self.store.state.try_borrow_mut().map_err(|_| R::Borrowed)?;
        if let Err(error) = state.fetch(end) {
            let _ = state.close();
            return Err(error);
        }
        let received = state.cache.get(self.position, count)?;
        output
            .get_mut(..count)
            .ok_or(R::Bounds)?
            .copy_from_slice(received);
        self.position = end;
        drop(state);
        self.expire_mark();
        Ok(count)
    }
    pub fn seek(&mut self, position: usize) -> Result<(), R> {
        self.check()?;
        if position > self.store.length {
            return Err(R::Bounds);
        }
        self.position = position;
        self.expire_mark();
        Ok(())
    }
    pub fn skip(&mut self, count: i64) -> Result<usize, R> {
        self.check()?;
        if count <= 0 {
            return Ok(0);
        }
        let remaining = self
            .store
            .length
            .checked_sub(self.position)
            .ok_or(R::Bounds)?;
        let skipped = u64::try_from(count)
            .map_err(|_| R::Arithmetic)?
            .min(u64::try_from(remaining).map_err(|_| R::Arithmetic)?);
        let skipped = usize::try_from(skipped).map_err(|_| R::Arithmetic)?;
        self.seek(self.position.checked_add(skipped).ok_or(R::Arithmetic)?)?;
        Ok(skipped)
    }
    pub fn mark(&mut self, read_limit: usize) -> Result<(), R> {
        self.check()?;
        self.mark = Some((
            self.position,
            self.position.checked_add(read_limit).ok_or(R::Arithmetic)?,
        ));
        Ok(())
    }
    pub fn reset(&mut self) -> Result<(), R> {
        self.check()?;
        self.position = self.mark.ok_or(R::Mark)?.0;
        Ok(())
    }
    pub fn available(&self) -> Result<usize, R> {
        self.check()?;
        self.store
            .state
            .try_borrow()
            .map_err(|_| R::Borrowed)?
            .cache
            .contiguous(self.position)
    }
    pub fn fork(&self) -> Result<EvidenceCursor<'a, S>, R> {
        self.check()?;
        Ok(EvidenceCursor {
            store: self.store,
            position: self.position,
            mark: None,
            closed: false,
        })
    }
    pub fn close(&mut self) {
        self.closed = true;
        self.position.zeroize();
        self.mark.zeroize();
    }
    fn expire_mark(&mut self) {
        if self.mark.is_some_and(|(_, limit)| self.position > limit) {
            self.mark = None;
        }
    }
}
impl<S: EvidenceSource> Drop for EvidenceCursor<'_, S> {
    fn drop(&mut self) {
        self.close();
    }
}
impl<S: EvidenceSource> zeroize::ZeroizeOnDrop for EvidenceCursor<'_, S> {}
