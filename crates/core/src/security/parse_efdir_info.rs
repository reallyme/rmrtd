// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::ErrorReason;
use crate::security::security_info::SecurityInfoError;

const EF_DIR_PROTOCOL_OID_DER_TLV: [u8; 8] = [0x06, 0x06, 0x67, 0x81, 0x08, 0x01, 0x01, 0x0D];

/// Owned directory evidence from ICAO Doc 9303 Part 11 (8th ed.), 9.2.10.
/// The ASN.1 OCTET STRING preserves the complete EF.DIR contents. Structural
/// decoding, directory semantics and issuer authentication are separate checks.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct EfdirInfo {
    efdir: crate::memory::SensitiveBytes,
}

impl EfdirInfo {
    pub const EF_DIR_PROTOCOL_OID: &'static str = "2.23.136.1.1.13";

    pub fn new(efdir: &[u8]) -> Result<Self, SecurityInfoError> {
        if efdir.len() > crate::security::infos::MAX_DIRECTORY_BYTES {
            return Err(crate::errors::SecurityInfoErrorReason::Size.into());
        }
        let mut raw = zeroize::Zeroizing::new(Vec::new());
        raw.try_reserve_exact(efdir.len())
            .map_err(|_| crate::errors::SecurityInfoErrorReason::Allocation)?;
        raw.extend_from_slice(efdir);
        Ok(Self {
            efdir: crate::memory::SensitiveBytes::from_vec(std::mem::take(&mut *raw)),
        })
    }

    pub fn efdir(&self) -> &[u8] {
        self.efdir.as_slice()
    }

    pub fn object_identifier(&self) -> &'static str {
        Self::EF_DIR_PROTOCOL_OID
    }

    pub fn protocol_oid_string(&self) -> &'static str {
        "id-EFDIR"
    }

    pub fn der_sequence(&self) -> Result<crate::memory::SensitiveBytes, SecurityInfoError> {
        let octets = crate::dg::encoding::encode_lds_envelope(4, &self.efdir)
            .map_err(|_| SecurityInfoError::InvalidData(ErrorReason::EncodeFailed))?;
        let size = EF_DIR_PROTOCOL_OID_DER_TLV
            .len()
            .checked_add(octets.len())
            .ok_or(crate::errors::SecurityInfoErrorReason::Arithmetic)?;
        let mut body = zeroize::Zeroizing::new(Vec::new());
        body.try_reserve_exact(size)
            .map_err(|_| crate::errors::SecurityInfoErrorReason::Allocation)?;
        body.extend_from_slice(&EF_DIR_PROTOCOL_OID_DER_TLV);
        body.extend_from_slice(&octets);
        crate::dg::encoding::encode_lds_envelope(0x30, &body)
            .map_err(|_| SecurityInfoError::InvalidData(ErrorReason::EncodeFailed))
    }
}
impl std::fmt::Debug for EfdirInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EfdirInfo([REDACTED])")
    }
}
