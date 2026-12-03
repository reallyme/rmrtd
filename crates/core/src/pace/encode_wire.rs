// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceErrorReason as Reason, PaceKeyReference, PaceStage, PaceSuite};
use crate::parsing::{
    ber_tlv::{parse_tlv_children, parse_tlv_exact},
    encoding::encode_frame,
};
use crate::security::infos::Mapping;
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;

pub const MAX_PACE_RESPONSE_BYTES: usize = 1026;
const MAX_PACE_BODY_BYTES: usize = 1024;
const TOKEN_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceParameterReference {
    Omit,
    Include,
}

/// Erasing APDU owner. Command chaining is part of the authenticated header.
pub struct PaceCommand {
    encoded: SensitiveBytes,
}
impl PaceCommand {
    pub fn select(
        suite: PaceSuite,
        reference: PaceKeyReference,
        parameter: PaceParameterReference,
    ) -> Result<Self, Reason> {
        let oid = encode_frame(&[0x80], suite.oid_value()).map_err(|_| Reason::Structure)?;
        let reference =
            encode_frame(&[0x83], &[reference.wire()?]).map_err(|_| Reason::Structure)?;
        let domain = if parameter == PaceParameterReference::Include {
            encode_frame(&[0x84], &[suite.domain().id()]).map_err(|_| Reason::Structure)?
        } else {
            SensitiveBytes::default()
        };
        let data = concatenate(&[&oid, &reference, &domain])?;
        command([0, 0x22, 0xc1, 0xa4], &data, false, 0)
    }
    pub fn general_authenticate(
        suite: PaceSuite,
        stage: PaceStage,
        value: &[u8],
    ) -> Result<Self, Reason> {
        let (tag, chained) = match stage {
            PaceStage::Nonce if value.is_empty() => (None, true),
            PaceStage::Mapping => {
                if suite.mapping() == Mapping::Integrated {
                    if value.len() != suite.mapping_nonce_len() {
                        return Err(Reason::Length);
                    }
                } else {
                    suite.decode_public(value)?;
                }
                (Some(0x81), true)
            }
            PaceStage::Agreement => {
                suite.decode_public(value)?;
                (Some(0x83), true)
            }
            PaceStage::Authentication if value.len() == TOKEN_BYTES => (Some(0x85), false),
            _ => return Err(Reason::Structure),
        };
        let inner = match tag {
            Some(tag) => encode_frame(&[tag], value).map_err(|_| Reason::Structure)?,
            None => SensitiveBytes::default(),
        };
        let data = encode_frame(&[0x7c], &inner).map_err(|_| Reason::Structure)?;
        // An extended DH response can exceed 256 bytes even though the key
        // itself is 256 bytes. Select extended Le from the public response bound.
        let response_bound = suite
            .group()?
            .element_len()
            .checked_add(8)
            .ok_or(Reason::Arithmetic)?;
        let key_response = stage == PaceStage::Agreement
            || (stage == PaceStage::Mapping && suite.mapping() != Mapping::Integrated);
        let le = if key_response && response_bound > 256 {
            65_536
        } else {
            256
        };
        // ICAO 9303-11 4.4.4.3: all GA commands form one command chain;
        // only the mutual-token command terminates that chain.
        command(
            [if chained { 0x10 } else { 0 }, 0x86, 0, 0],
            &data,
            true,
            le,
        )
    }
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
}
impl zeroize::ZeroizeOnDrop for PaceCommand {}
impl std::fmt::Debug for PaceCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaceCommand([REDACTED])")
    }
}

fn command(header: [u8; 4], data: &[u8], has_le: bool, le: u32) -> Result<PaceCommand, Reason> {
    if data.len() > MAX_PACE_BODY_BYTES {
        return Err(Reason::Size);
    }
    let extended = data.len() > 255 || le > 256;
    let lc = u16::try_from(data.len())
        .map_err(|_| Reason::Length)?
        .to_be_bytes();
    let length = if extended {
        concatenate(&[&[0], &lc])?
    } else {
        concatenate(&[&[u8::try_from(data.len()).map_err(|_| Reason::Length)?]])?
    };
    let expected = if !has_le {
        SensitiveBytes::default()
    } else if extended {
        concatenate(&[&[0, 0]])?
    } else {
        concatenate(&[&[0]])?
    };
    Ok(PaceCommand {
        encoded: concatenate(&[&header, &length, data, &expected])?,
    })
}

pub(super) fn concatenate(parts: &[&[u8]]) -> Result<SensitiveBytes, Reason> {
    let length = parts.iter().try_fold(0usize, |size, part| {
        size.checked_add(part.len()).ok_or(Reason::Arithmetic)
    })?;
    if length > MAX_PACE_RESPONSE_BYTES {
        return Err(Reason::Size);
    }
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(length)
        .map_err(|_| Reason::Allocation)?;
    for part in parts {
        output.extend_from_slice(part);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *output)))
}

pub(super) fn response_value(raw: &[u8], tag: u32) -> Result<&[u8], Reason> {
    let outer = envelope(raw)?;
    let value = parse_tlv_exact(outer).map_err(|_| Reason::Structure)?;
    if value.tag != tag {
        return Err(Reason::Structure);
    }
    Ok(value.value)
}
pub(super) fn response_data(raw: &[u8]) -> Result<&[u8], Reason> {
    if raw.len() < 2 || raw.len() > MAX_PACE_RESPONSE_BYTES {
        return Err(Reason::Length);
    }
    let end = raw.len().checked_sub(2).ok_or(Reason::Arithmetic)?;
    let status = raw.get(end..).ok_or(Reason::Length)?;
    let word = u16::from_be_bytes([status[0], status[1]]);
    if word != 0x9000 {
        return Err(Reason::Denied(word));
    }
    raw.get(..end).ok_or(Reason::Length)
}
fn envelope(raw: &[u8]) -> Result<&[u8], Reason> {
    if raw.len() > MAX_PACE_BODY_BYTES {
        return Err(Reason::Size);
    }
    let outer = parse_tlv_exact(raw).map_err(|_| Reason::Structure)?;
    if outer.tag != 0x7c {
        return Err(Reason::Structure);
    }
    Ok(outer.value)
}
pub(super) struct AuthenticationView<'a> {
    pub token: &'a [u8],
    pub encrypted_cam: Option<&'a [u8]>,
    pub current_car: Option<&'a [u8]>,
    pub previous_car: Option<&'a [u8]>,
}
pub(super) fn authentication_response(
    suite: PaceSuite,
    raw: &[u8],
) -> Result<AuthenticationView<'_>, Reason> {
    let values = parse_tlv_children(envelope(raw)?).map_err(|_| Reason::Structure)?;
    if values
        .first()
        .is_none_or(|field| field.tag != 0x86 || field.value.len() != TOKEN_BYTES)
        || values.len() > 4
    {
        return Err(Reason::Structure);
    }
    let mut fields = values.iter().skip(1).peekable();
    let current_car = if fields.peek().is_some_and(|field| field.tag == 0x87) {
        Some(car(fields.next().ok_or(Reason::Structure)?.value)?)
    } else {
        None
    };
    let previous_car = if fields.peek().is_some_and(|field| field.tag == 0x88) {
        if current_car.is_none() {
            return Err(Reason::Structure);
        }
        Some(car(fields.next().ok_or(Reason::Structure)?.value)?)
    } else {
        None
    };
    let encrypted_cam = if suite.mapping() == Mapping::ChipAuthentication {
        let field = fields.next().ok_or(Reason::Structure)?;
        let width = suite.group()?.scalar_len();
        let padded = width
            .checked_div(16)
            .and_then(|blocks| blocks.checked_add(1))
            .and_then(|blocks| blocks.checked_mul(16))
            .ok_or(Reason::Arithmetic)?;
        if field.tag != 0x8a || field.value.len() != padded {
            return Err(Reason::Structure);
        }
        Some(field.value)
    } else {
        None
    };
    if fields.next().is_some() {
        return Err(Reason::Structure);
    }
    Ok(AuthenticationView {
        token: values[0].value,
        encrypted_cam,
        current_car,
        previous_car,
    })
}
fn car(value: &[u8]) -> Result<&[u8], Reason> {
    // Keep received hints bounded and reject unassigned character codes per
    // BSI TR-03110-3 D.2.1.4. CVC reference semantics belong to TA validation.
    if value.is_empty()
        || value.len() > 16
        || value
            .iter()
            .any(|byte| matches!(byte, 0..=0x1f | 0x7f..=0x9f))
    {
        return Err(Reason::Structure);
    }
    Ok(value)
}
