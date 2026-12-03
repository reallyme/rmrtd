// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FileReadErrorReason, read_file};
use std::io::Write;

#[test]
fn rejects_oversized_sparse_file_before_allocation() -> Result<(), std::io::Error> {
    let file = tempfile::NamedTempFile::new()?;
    file.as_file().set_len(1_048_576)?;
    assert_eq!(read_file(file.path(), 32), Err(FileReadErrorReason::Size));
    Ok(())
}

#[test]
fn reads_exact_boundary_and_reports_missing_file() -> Result<(), std::io::Error> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(b"data")?;
    assert_eq!(
        read_file(file.path(), 4).as_deref().map(Vec::as_slice),
        Ok(b"data".as_slice())
    );
    let missing = file.path().with_extension("absent");
    assert_eq!(read_file(&missing, 4), Err(FileReadErrorReason::NotFound));
    Ok(())
}
