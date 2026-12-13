// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceErrorReason as Reason, PaceSuite};
use crate::parsing::encoding::encode_frame;
use crate::security::infos::Agreement;
use rmrtd_crypto::prime_groups::GroupElement;
use rmrtd_crypto::primitives::{align_unsigned, trim_leading_zeroes};
use rmrtd_types::SensitiveBytes;

impl PaceSuite {
    pub(super) fn decode_public(self, raw: &[u8]) -> Result<GroupElement, Reason> {
        let group = self.group()?;
        if self.agreement() == Agreement::Dh {
            // ICAO 9303-11 9.4.1/9.4.5 use minimal unsigned public integers.
            // The primitive boundary separately requires exact field widths.
            if raw.is_empty() || raw.first() == Some(&0) || raw.len() > group.field_len() {
                return Err(Reason::Structure);
            }
            let padded = align_unsigned(raw, group.field_len())?;
            Ok(group.element(&padded)?)
        } else {
            Ok(group.element(raw)?)
        }
    }
    pub(super) fn public_octets(self, element: &GroupElement) -> Result<&[u8], Reason> {
        if element.group() != self.group()? {
            return Err(Reason::Domain);
        }
        Ok(if self.agreement() == Agreement::Dh {
            trim_leading_zeroes(element.encoding())
        } else {
            element.encoding()
        })
    }
    pub(super) fn authentication_input(
        self,
        element: &GroupElement,
    ) -> Result<SensitiveBytes, Reason> {
        // ICAO 9303-11 4.4.3.4 and 9.4: known domain context omits parameters
        // but retains the exact protocol OID and the peer's public key value.
        let oid = encode_frame(&[0x06], self.oid_value()).map_err(|_| Reason::Structure)?;
        let tag = if self.agreement() == Agreement::Dh {
            0x84
        } else {
            0x86
        };
        let key =
            encode_frame(&[tag], self.public_octets(element)?).map_err(|_| Reason::Structure)?;
        let contents = super::wire::concatenate(&[&oid, &key])?;
        encode_frame(&[0x7f, 0x49], &contents).map_err(|_| Reason::Structure)
    }
}
