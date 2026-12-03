// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::error::fail;
use super::{Asn1Error, DerValue, Tag};
use crate::errors::BerTlvErrorReason;
impl DerValue<'_> {
    pub fn boolean(self) -> Result<bool, Asn1Error> {
        canonical_boolean(self.expect_tag(Tag::BOOLEAN)?.contents())
    }
    /// Local OCTET STRING field profile: exactly one canonical zero/true octet.
    pub fn octet_boolean(self) -> Result<bool, Asn1Error> {
        canonical_boolean(self.expect_tag(Tag::OCTET_STRING)?.contents())
    }
}
fn canonical_boolean(contents: &[u8]) -> Result<bool, Asn1Error> {
    // X.690 8.2.1 and 11.1 apply to BOOLEAN; octet_boolean explicitly opts into this profile.
    match contents {
        [0] => Ok(false),
        [255] => Ok(true),
        _ => Err(fail(BerTlvErrorReason::InvalidBoolean)),
    }
}
