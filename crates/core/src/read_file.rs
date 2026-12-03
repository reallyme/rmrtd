// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded server-side file ingestion. Callers supply the artifact-specific policy.
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum FileReadErrorReason {
    #[error("file not found")]
    NotFound,
    #[error("file I/O failed")]
    Io,
    #[error("file exceeds local size policy or changed during read")]
    Size,
}

pub(crate) const MAX_TRUST_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn read_file(
    path: &Path,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, FileReadErrorReason> {
    let mut file = File::open(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => FileReadErrorReason::NotFound,
        _ => FileReadErrorReason::Io,
    })?;
    let metadata = file.metadata().map_err(|_| FileReadErrorReason::Io)?;
    if !metadata.is_file() {
        return Err(FileReadErrorReason::Io);
    }
    let length = usize::try_from(metadata.len()).map_err(|_| FileReadErrorReason::Size)?;
    if length > maximum {
        return Err(FileReadErrorReason::Size);
    }
    // Allocate once: growth must not release an uncleared staging allocation.
    // Concurrent truncation/growth is rejected instead of trusting stale metadata.
    let mut bytes = Zeroizing::new(vec![0; length]);
    file.read_exact(&mut bytes)
        .map_err(|_| FileReadErrorReason::Io)?;
    let mut extra = Zeroizing::new([0_u8; 1]);
    if file
        .read(extra.as_mut())
        .map_err(|_| FileReadErrorReason::Io)?
        != 0
    {
        return Err(FileReadErrorReason::Size);
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "tests/test_read_file.rs"]
mod tests;
