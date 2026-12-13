// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::DigestAlgorithm;
use rmrtd_types::passport::CmsErrorReason as Reason;
// Local bound shared by public-key and CMS signature parameter schemas.
const MAX_PSS_PARAMETER_BYTES: usize = 4096;
const DEFAULT_SALT_BYTES: u32 = 20;
const MAX_SALT_BYTES: u32 = 1024;
// Public algorithm restrictions contain no keys or received evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PssParameters {
    pub hash: DigestAlgorithm,
    pub mgf_hash: DigestAlgorithm,
    pub salt_length: u32,
}
fn algorithm(raw: &[u8]) -> Result<(&[u8], Option<&[u8]>), Reason> {
    let body = super::der::exact(raw, 48).map_err(|_| Reason::Structure)?;
    if body.is_empty() {
        return Err(Reason::Parameters);
    }
    let (tag, oid, end) = super::der::read(body).map_err(|_| Reason::Der)?;
    if tag != 6 || oid.len() > 64 {
        return Err(Reason::Structure);
    }
    super::der::oid(oid).map_err(|_| Reason::Der)?;
    let tail = body.get(end..).ok_or(Reason::Der)?;
    if tail.is_empty() {
        return Ok((oid, None));
    }
    let (_, _, end) = super::der::read(tail).map_err(|_| Reason::Der)?;
    if end != tail.len() {
        return Err(Reason::Parameters);
    }
    Ok((oid, Some(tail)))
}
fn digest(raw: &[u8]) -> Result<DigestAlgorithm, Reason> {
    let (oid, params) = algorithm(raw)?;
    if params.is_some_and(|value| value != [5, 0]) {
        return Err(Reason::Parameters);
    }
    DigestAlgorithm::from_oid(oid).map_err(|_| Reason::DigestAlgorithm)
}
fn integer(raw: &[u8]) -> Result<u32, Reason> {
    let body = super::der::exact(raw, 2).map_err(|_| Reason::Structure)?;
    let value = super::der::positive(body).map_err(|_| Reason::Structure)?;
    value.iter().try_fold(0u32, |n, byte| {
        n.checked_mul(256)
            .and_then(|n| n.checked_add(u32::from(*byte)))
            .ok_or(Reason::Structure)
    })
}
impl PssParameters {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_PSS_PARAMETER_BYTES {
            return Err(Reason::Size);
        }
        let mut tail = super::der::exact(raw, 48).map_err(|_| Reason::PssParameters)?;
        let mut out = Self {
            hash: DigestAlgorithm::Sha1,
            mgf_hash: DigestAlgorithm::Sha1,
            salt_length: DEFAULT_SALT_BYTES,
        };
        let mut previous = None;
        // RFC 4055 3.1 and X.690 11.5 require ordered, unique fields with
        // DEFAULT values omitted. Absent fields retain the specified defaults.
        while !tail.is_empty() {
            let (tag, contents, end) = super::der::read(tail).map_err(|_| Reason::PssParameters)?;
            if !(0xa0..=0xa3).contains(&tag) || previous.is_some_and(|prior| prior >= tag) {
                return Err(Reason::PssParameters);
            }
            previous = Some(tag);
            tail = tail.get(end..).ok_or(Reason::PssParameters)?;
            let (_, _, inner_end) =
                super::der::read(contents).map_err(|_| Reason::PssParameters)?;
            if inner_end != contents.len() {
                return Err(Reason::PssParameters);
            }
            match tag {
                0xa0 => {
                    out.hash = digest(contents)?;
                    if out.hash == DigestAlgorithm::Sha1 {
                        return Err(Reason::Der);
                    }
                }
                0xa1 => {
                    let (oid, parameters) = algorithm(contents)?;
                    if oid != [42, 134, 72, 134, 247, 13, 1, 1, 8] {
                        return Err(Reason::PssParameters);
                    }
                    out.mgf_hash = digest(parameters.ok_or(Reason::PssParameters)?)?;
                    if out.mgf_hash == DigestAlgorithm::Sha1 {
                        return Err(Reason::Der);
                    }
                }
                0xa2 => {
                    out.salt_length = integer(contents).map_err(|_| Reason::PssParameters)?;
                    if out.salt_length > MAX_SALT_BYTES {
                        return Err(Reason::PssParameters);
                    }
                    if out.salt_length == DEFAULT_SALT_BYTES {
                        return Err(Reason::Der);
                    }
                }
                0xa3 => {
                    return Err(if integer(contents)? == 1 {
                        Reason::Der
                    } else {
                        Reason::PssParameters
                    });
                }
                _ => return Err(Reason::PssParameters),
            }
        }
        Ok(out)
    }
}
