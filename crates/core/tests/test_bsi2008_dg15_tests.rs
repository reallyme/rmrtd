// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
use rmrtd_core::errors::{DataGroupValidationError, PassportValidationError};
use rmrtd_core::parse_data_group;
#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg15_rejects_negative_rsa_modulus_integer() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("Datagroup15.bin")?;
    let raw = raw.as_slice();
    assert_eq!(raw.len(), 164);
    // The modulus begins CF without a sign-preserving 00. X.690 8.3.3
    // encodes this as a negative INTEGER, which cannot be an RSA modulus.
    assert_eq!(&raw[28..32], &[2, 0x81, 0x80, 0xcf]);
    assert_eq!(
        parse_data_group(raw).err(),
        Some(DataGroupValidationError::InvalidAsn1Value)
    );
    Ok(())
}
