// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::DataGroupValidationError;
use rmrtd_core::dg::mrz_info::{MrzDocumentType, parse_mrz_text};

fn parse_document_layout() -> Result<MrzDocumentType, DataGroupValidationError> {
    let mrz = parse_mrz_text(concat!(
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\n",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    ))?;
    Ok(mrz.document_type())
}

fn main() -> Result<(), DataGroupValidationError> {
    parse_document_layout().map(|_layout| ())
}
