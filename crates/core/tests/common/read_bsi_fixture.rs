// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::{ErrorReason, PassportValidationError};
use rmrtd_core::memory::SensitiveBytes;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::PathBuf;

const MAX_FIXTURE_BYTES: u64 = 64 * 1024;

pub(crate) fn read(name: &str) -> Result<SensitiveBytes, PassportValidationError> {
    let invalid = PassportValidationError::Validation(ErrorReason::InvalidInput);
    let size = || PassportValidationError::Validation(ErrorReason::SizeViolation);
    let root = std::env::var_os("RMRTD_BSI_FIXTURE_DIR")
        .map(PathBuf::from)
        .ok_or(PassportValidationError::Validation(
            ErrorReason::MissingData,
        ))?;
    if !root.is_absolute() {
        return Err(invalid);
    }
    let mut file = File::open(root.join(name)).map_err(io_error)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() || !(1..=MAX_FIXTURE_BYTES).contains(&metadata.len()) {
        return Err(size());
    }

    // Allocate the complete buffer before reading the specimen so growth
    // cannot leave an uncleared copy in a retired allocation.
    let length = usize::try_from(metadata.len()).map_err(|_| size())?;
    let mut storage = Vec::new();
    storage.try_reserve_exact(length).map_err(|_| size())?;
    storage.resize(length, 0);
    let mut bytes = SensitiveBytes::from_vec(storage);
    file.read_exact(bytes.as_mut_slice()).map_err(io_error)?;
    let mut extra = zeroize::Zeroizing::new([0_u8; 1]);
    if file.read(extra.as_mut()).map_err(io_error)? != 0 {
        return Err(size());
    }
    Ok(bytes)
}

fn io_error(error: std::io::Error) -> PassportValidationError {
    let reason = match error.kind() {
        ErrorKind::NotFound => ErrorReason::MissingData,
        _ => ErrorReason::ExternalDependencyFailure,
    };
    PassportValidationError::Validation(reason)
}
