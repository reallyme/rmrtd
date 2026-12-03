// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::fields::{explicit, integer, is_context, octets, oid, sequence, tag};
use super::{CmsDigest, CmsErrorReason as Reason, CmsSignature};
use crate::parsing::asn1::DerValue;
use time::{Date, Month};
// Independent local budget for SEQUENCE OF revoked certificates. The shared
// DER depth and node limits and the provider's byte limit still apply.
const MAX_CRL_ENTRIES: usize = 1024;
const MAX_CRL_EXTENSIONS: usize = 16;
const MAX_CRL_SERIAL_BYTES: usize = 32;
const MAX_CRL_NUMBER_BYTES: usize = 20;
const MAX_CRL_KEY_IDENTIFIER_BYTES: usize = 64;
pub(super) struct DirectCrlView<'a> {
    pub raw: &'a [u8],
    pub tbs: &'a [u8],
    pub issuer: &'a [u8],
    pub aki: &'a [u8],
    pub algorithm: CmsSignature,
    pub signature: &'a [u8],
    pub this_update: i64,
    pub next_update: Option<i64>,
    pub revoked: Vec<RevokedView<'a>>,
}
pub(super) struct RevokedView<'a> {
    pub serial: &'a [u8],
    pub at: i64,
}
impl<'a> DirectCrlView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        let root = sequence(
            DerValue::parse_with_child_limit(raw, MAX_CRL_ENTRIES).map_err(|_| Reason::Crl)?,
        )?;
        if root.len() != 3 || !tag(root[2], 3, false) {
            return Err(Reason::Crl);
        }
        let signature = root[2].contents();
        let (padding, signature) = signature.split_first().ok_or(Reason::Crl)?;
        if *padding != 0 || signature.is_empty() || signature.len() > super::MAX_CMS_SIGNATURE_BYTES
        {
            return Err(Reason::Crl);
        }
        let tbs = sequence(root[0])?;
        if !(5..=7).contains(&tbs.len())
            || integer(tbs[0])? != 1
            || !tag(tbs[2], 16, true)
            || tbs[1].encoded() != root[1].encoded()
        {
            return Err(Reason::Crl);
        }
        let algorithm = [
            CmsDigest::Sha224,
            CmsDigest::Sha256,
            CmsDigest::Sha384,
            CmsDigest::Sha512,
        ]
        .into_iter()
        .find_map(|digest| CmsSignature::parse(root[1].encoded(), digest).ok())
        .ok_or(Reason::AlgorithmPolicy)?;
        let this_update = time(tbs[3])?;
        let mut index = 4_usize;
        let next_update = if tbs
            .get(index)
            .is_some_and(|v| tag(*v, 23, false) || tag(*v, 24, false))
        {
            let at = time(tbs[index])?;
            index = index.checked_add(1).ok_or(Reason::Arithmetic)?;
            if at < this_update {
                return Err(Reason::Crl);
            }
            Some(at)
        } else {
            None
        };
        let mut revoked: Vec<RevokedView<'a>> = Vec::new();
        if tbs.get(index).is_some_and(|v| tag(*v, 16, true)) {
            let entries = tbs[index]
                .sequence_with_child_limit(MAX_CRL_ENTRIES)
                .map_err(|_| Reason::Crl)?;
            revoked
                .try_reserve_exact(entries.len())
                .map_err(|_| Reason::Allocation)?;
            for entry in entries {
                let fields = sequence(entry)?;
                if !(2..=3).contains(&fields.len()) {
                    return Err(Reason::Crl);
                }
                let serial = serial(fields[0])?;
                let at = time(fields[1])?;
                if let Some(extensions) = fields.get(2) {
                    validate_extensions(*extensions, true)?;
                }
                revoked.push(RevokedView { serial, at });
            }
            revoked.sort_unstable_by(|first, second| first.serial.cmp(second.serial));
            if revoked
                .windows(2)
                .any(|entries| entries[0].serial == entries[1].serial)
            {
                return Err(Reason::Crl);
            }
            index = index.checked_add(1).ok_or(Reason::Arithmetic)?;
        }
        let extensions = *tbs.get(index).ok_or(Reason::Crl)?;
        if index.checked_add(1).ok_or(Reason::Arithmetic)? != tbs.len()
            || !is_context(extensions, 0, true)
        {
            return Err(Reason::Crl);
        }
        let aki = validate_extensions(explicit(extensions, 0)?, false)?.ok_or(Reason::Crl)?;
        Ok(Self {
            raw,
            tbs: root[0].encoded(),
            issuer: tbs[2].encoded(),
            aki,
            algorithm,
            signature,
            this_update,
            next_update,
            revoked,
        })
    }
}
fn serial(value: DerValue<'_>) -> Result<&[u8], Reason> {
    if !tag(value, 2, false) {
        return Err(Reason::Crl);
    }
    let raw = value.contents();
    if raw.is_empty() || raw.len() > MAX_CRL_SERIAL_BYTES || raw[0] & 128 != 0 {
        return Err(Reason::Crl);
    }
    crate::validator::truststore::serial::der_serial_magnitude(raw).map_err(|_| Reason::Crl)
}
fn time(value: DerValue<'_>) -> Result<i64, Reason> {
    let raw = value.contents();
    let (year, tail) = if tag(value, 23, false) && raw.len() == 13 {
        let yy = decimal(raw.get(..2).ok_or(Reason::Crl)?)?;
        (
            if yy >= 50 { 1900 + yy } else { 2000 + yy },
            raw.get(2..).ok_or(Reason::Crl)?,
        )
    } else if tag(value, 24, false) && raw.len() == 15 {
        (
            decimal(raw.get(..4).ok_or(Reason::Crl)?)?,
            raw.get(4..).ok_or(Reason::Crl)?,
        )
    } else {
        return Err(Reason::Crl);
    };
    if tail.last() != Some(&b'Z') {
        return Err(Reason::Crl);
    }
    let part = |start: usize| -> Result<u8, Reason> {
        let end = start.checked_add(2).ok_or(Reason::Arithmetic)?;
        u8::try_from(decimal(tail.get(start..end).ok_or(Reason::Crl)?)?).map_err(|_| Reason::Crl)
    };
    let month = Month::try_from(part(0)?).map_err(|_| Reason::Crl)?;
    let date = Date::from_calendar_date(year, month, part(2)?).map_err(|_| Reason::Crl)?;
    Ok(date
        .with_hms(part(4)?, part(6)?, part(8)?)
        .map_err(|_| Reason::Crl)?
        .as_utc()
        .unix_timestamp())
}
fn decimal(raw: &[u8]) -> Result<i32, Reason> {
    raw.iter().try_fold(0_i32, |n, b| {
        if !b.is_ascii_digit() {
            return Err(Reason::Crl);
        }
        n.checked_mul(10)
            .and_then(|n| n.checked_add(i32::from(b - b'0')))
            .ok_or(Reason::Arithmetic)
    })
}
fn validate_extensions(value: DerValue<'_>, entry: bool) -> Result<Option<&[u8]>, Reason> {
    let extensions = sequence(value)?;
    if extensions.len() > MAX_CRL_EXTENSIONS {
        return Err(Reason::Crl);
    }
    let mut seen = Vec::new();
    seen.try_reserve_exact(extensions.len())
        .map_err(|_| Reason::Allocation)?;
    let mut aki = None;
    let mut number = false;
    for extension in extensions {
        let fields = sequence(extension)?;
        if !(2..=3).contains(&fields.len()) {
            return Err(Reason::Crl);
        }
        let id = oid(fields[0])?;
        if seen.contains(&id) {
            return Err(Reason::Crl);
        }
        seen.push(id);
        let critical = if fields.len() == 3 {
            if !tag(fields[1], 1, false) || fields[1].contents() != [255] {
                return Err(Reason::Crl);
            }
            true
        } else {
            false
        };
        let body = octets(*fields.last().ok_or(Reason::Crl)?)?;
        match (entry, id) {
            (false, [85, 29, 35]) => {
                if critical {
                    return Err(Reason::Crl);
                }
                let values = sequence(DerValue::parse(body).map_err(|_| Reason::Crl)?)?;
                if values.len() != 1
                    || !is_context(values[0], 0, false)
                    || values[0].contents().is_empty()
                    || values[0].contents().len() > MAX_CRL_KEY_IDENTIFIER_BYTES
                {
                    return Err(Reason::Crl);
                }
                aki = Some(values[0].contents());
            }
            (false, [85, 29, 20]) => {
                if critical {
                    return Err(Reason::Crl);
                }
                let integer = DerValue::parse(body).map_err(|_| Reason::Crl)?;
                if serial(integer)?.len() > MAX_CRL_NUMBER_BYTES {
                    return Err(Reason::Crl);
                }
                number = true;
            }
            // RFC 5280 5.2.4–5.2.5: a complete direct CRL cannot stand in for
            // delta, indirect, distribution-point or reason-restricted processing.
            (false, [85, 29, 27 | 28]) | (true, [85, 29, 29]) => return Err(Reason::Crl),
            (true, [85, 29, 21]) => {
                let reason = DerValue::parse(body).map_err(|_| Reason::Crl)?;
                if critical
                    || !tag(reason, 10, false)
                    || reason.contents().len() != 1
                    || !matches!(reason.contents()[0], 0..=6 | 9 | 10)
                {
                    return Err(Reason::Crl);
                }
            }
            (true, [85, 29, 24]) => {
                if critical {
                    return Err(Reason::Crl);
                }
                time(DerValue::parse(body).map_err(|_| Reason::Crl)?)?;
            }
            _ if critical => return Err(Reason::Crl),
            _ => {}
        }
    }
    if !entry && !number {
        return Err(Reason::Crl);
    }
    Ok(aki)
}
