// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::infos::SecurityProtocol;
use crate::errors::SecurityInfoErrorReason as Reason;
use crate::parsing::ber_tlv::parse_tlv_exact;

const MAX_PROTOCOL_OID_TEXT_BYTES: usize = 64;

/// Bridge bounded host text to the same protocol registry used by DER parsing.
pub(crate) fn resolve_protocol(oid: &str) -> Result<SecurityProtocol, Reason> {
    // This is a local adapter bound. Callers separately require their assigned
    // canonical namespace before any text reaches the shared OID encoder.
    if oid.len() > MAX_PROTOCOL_OID_TEXT_BYTES {
        return Err(Reason::Size);
    }
    let encoded =
        rmrtd_crypto::protocol_primitives::encode_oid_der(oid).map_err(|_| Reason::Der)?;
    let value = parse_tlv_exact(&encoded).map_err(|_| Reason::Der)?;
    Ok(SecurityProtocol::from_oid(value.value))
}
